package browserrecon

import (
	"context"
	"net/url"
	"strings"

	"github.com/lamcao/aipentest/internal/plan"
	"github.com/ysmood/gson"
)

// Form is a <form> found on a rendered page. It enumerates every form for
// classification; it is distinct from FormField/FormSubmission, which drive a
// login form.
type Form struct {
	Action, Method string
	Fields         []string
	// Index is the form's position in document.forms in the snapshot that
	// produced it; DriveForms submits by this index, never by selector.
	Index int
	// PageURL is the page the form was rendered from; the active CSRF proof
	// re-renders it to read the form's live values. FormItems ignores it.
	PageURL string
}

// formsJS collects every form on the page: raw action attribute (resolved
// later against the page URL), method, and named field names.
const formsJS = `() => Array.from(document.forms).map((f, i) => ({
	index: i,
	action: f.getAttribute('action') || '',
	method: (f.getAttribute('method') || 'get'),
	fields: Array.from(f.elements).map(e => e.name).filter(n => n)
}))`

// formClass is a neutral class. plan.Classify treats unknown classes as
// mutating, so "form" is listed in plan.readClasses: a form is read-safe only at
// GET; every other method is classified mutating by method.
const formClass = "form"

// parseForms converts the JSON produced by formsJS.
func parseForms(arr []gson.JSON) []Form {
	var out []Form
	for _, f := range arr {
		form := Form{Index: f.Get("index").Int(), Action: f.Get("action").Str(), Method: f.Get("method").Str()}
		for _, n := range f.Get("fields").Arr() {
			form.Fields = append(form.Fields, n.Str())
		}
		out = append(out, form)
	}
	return out
}

// FormItems turns forms into plan items. Mutating forms (per plan.Classify) are
// proposed for approval; the method defaults to GET when blank.
func FormItems(forms []Form, pageURL string) []plan.Item {
	base, _ := url.Parse(pageURL)
	var out []plan.Item
	for _, f := range forms {
		target := pageURL
		if a := strings.TrimSpace(f.Action); a != "" && base != nil {
			if ref, err := url.Parse(a); err == nil {
				target = base.ResolveReference(ref).String()
			}
		}
		param := ""
		if len(f.Fields) > 0 {
			param = f.Fields[0]
		}
		out = append(out, plan.Item{
			Class:    formClass,
			Target:   target,
			Param:    param,
			Mutating: plan.Classify(formClass, formMethod(f)),
			Status:   plan.StatusProposed,
		})
	}
	return out
}

func formMethod(f Form) string {
	m := strings.ToUpper(strings.TrimSpace(f.Method))
	if m == "" {
		return "GET"
	}
	return m
}

// IndexSubmitter submits a GET form identified by its document.forms index.
// Implementations MUST re-check at submit time that the form's method is GET
// and refuse otherwise, so safety does not rest on the caller's filter alone.
type IndexSubmitter interface {
	SubmitFormByIndex(ctx context.Context, index int) error
}

// DriveForms returns plan items for every form on the page and submits ONLY
// GET forms, by DOM index, through the page's IndexSubmitter. Mutating forms
// are never submitted during discovery; they remain proposed plan items. A
// failure on one form is non-fatal (the form is skipped). A page that is not an
// IndexSubmitter is not driven (items are still returned).
func DriveForms(ctx context.Context, page Page, pageURL string) ([]plan.Item, error) {
	forms := page.Forms()
	items := FormItems(forms, pageURL)
	sub, ok := page.(IndexSubmitter)
	if !ok {
		return items, nil
	}
	for i, f := range forms {
		if items[i].Mutating || formMethod(f) != "GET" {
			continue
		}
		if ctx.Err() != nil {
			break
		}
		_ = sub.SubmitFormByIndex(ctx, f.Index) // skip on failure, keep going
	}
	return items, nil
}

// FormValues is a form's current field values as the DOM holds them (hidden
// inputs, such as a CSRF token, included), plus its raw action and method.
type FormValues struct {
	Action, Method string
	Fields         map[string]string
}

// FormReader is an optional Browser extension (type-asserted, like DOMXSSProber)
// that renders pageURL and reads one form's CURRENT field values from the DOM by
// document.forms index. It is read-only: implementations MUST NOT submit, click or otherwise
// mutate the form or page.
type FormReader interface {
	ReadFormValues(ctx context.Context, pageURL string, index int) (FormValues, error)
}

// formValuesJS reads document.forms[i].elements as name -> value. It returns
// null when the form does not exist. Unchecked checkboxes/radios and unnamed
// or button-like elements are skipped (they would not be submitted).
const formValuesJS = `(i) => {
	const f = document.forms[i];
	if (!f) return null;
	const fields = {};
	for (const e of Array.from(f.elements)) {
		if (!e.name) continue;
		const t = (e.type || '').toLowerCase();
		if (t === 'submit' || t === 'button' || t === 'reset' || t === 'image' || t === 'file') continue;
		if ((t === 'checkbox' || t === 'radio') && !e.checked) continue;
		fields[e.name] = e.value;
	}
	return {action: f.getAttribute('action') || '', method: f.getAttribute('method') || 'get', fields: fields};
}`
