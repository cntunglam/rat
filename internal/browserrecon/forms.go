package browserrecon

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"github.com/lamcao/aipentest/internal/plan"
)

// Form is a <form> found on a rendered page. It enumerates every form for
// classification; it is distinct from FormField/FormSubmission, which drive a
// login form.
type Form struct {
	Action, Method string
	Fields         []string
}

// formsJS collects every form on the page: raw action attribute (resolved
// later against the page URL), method, and named field names.
const formsJS = `() => Array.from(document.forms).map(f => ({
	action: f.getAttribute('action') || '',
	method: (f.getAttribute('method') || 'get'),
	fields: Array.from(f.elements).map(e => e.name).filter(n => n)
}))`

// formClass is a known read-oriented plan class (plan.Classify defaults unknown
// classes to mutating), so GET forms are non-mutating and POST forms mutating.
const (
	formClass   = "reflected-xss"
	formCheckID = "form-submit"
)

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
			CheckID:  formCheckID,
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

// DriveForms returns plan items for every form on the page and submits ONLY
// the non-mutating (GET) ones, through the page's FormPage. Mutating forms are
// never submitted during discovery; they remain proposed plan items. A page
// that is not a FormPage is not driven (items are still returned).
func DriveForms(ctx context.Context, page Page, pageURL string) ([]plan.Item, error) {
	forms := page.Forms()
	items := FormItems(forms, pageURL)
	fp, ok := page.(FormPage)
	if !ok {
		return items, nil
	}
	for i, f := range forms {
		if items[i].Mutating {
			continue
		}
		sel := fmt.Sprintf(`form[action=%q] [type=submit]`, f.Action)
		if _, err := fp.SubmitForm(ctx, FormSubmission{SubmitSelector: sel}); err != nil {
			return items, err
		}
	}
	return items, nil
}
