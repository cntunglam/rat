-- Tech-stack fingerprint knowledge base. Source of truth for patterns.db.
-- Extend by adding INSERT rows. patterns.db is derived from this file: on Open,
-- a hash of this file is compared with the one stored in the DB (kb_meta) and
-- the DB is dropped and rebuilt whenever they differ.

CREATE TABLE IF NOT EXISTS tech_signatures (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    tech        TEXT NOT NULL,
    category    TEXT NOT NULL,
    -- source: header | cookie | meta | body | path | favicon
    -- NOTE: recon does not capture page bodies; 'body' rules only match script
    -- srcs and generator metas, so only add body rules that can match those.
    -- For source='header', match_value is "Name: value" (e.g. "Server: nginx"),
    -- matched against that header's value per match_type. For source='cookie',
    -- match_value is the cookie name. For 'body' it is the text/regex searched;
    -- for 'path' it is the URL path probed.
    source      TEXT NOT NULL,
    match_type  TEXT NOT NULL,   -- equals | contains | regex | exists
    match_value TEXT NOT NULL,
    confidence  INTEGER NOT NULL DEFAULT 50
);

CREATE TABLE IF NOT EXISTS tech_nuclei_tags (
    tech       TEXT NOT NULL,
    nuclei_tag TEXT NOT NULL,
    PRIMARY KEY (tech, nuclei_tag)
);

CREATE TABLE IF NOT EXISTS tech_exclusive_groups (
    tech       TEXT NOT NULL,
    group_name TEXT NOT NULL,
    PRIMARY KEY (tech, group_name)
);

CREATE TABLE IF NOT EXISTS tech_checks (
    tech        TEXT NOT NULL,   -- "*" applies to every target
    check_id    TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (tech, check_id)
);

INSERT INTO tech_signatures (tech, category, source, match_type, match_value, confidence) VALUES
    ('nginx',     'web-server', 'header', 'contains', 'Server: nginx',          90),
    ('apache',    'web-server', 'header', 'contains', 'Server: Apache',         90),
    ('php',       'language',   'cookie', 'equals',   'PHPSESSID',              80),
    ('php',       'language',   'header', 'contains', 'X-Powered-By: PHP',      90),
    ('wordpress', 'cms',        'body',   'contains', '/wp-content/',           85),
    ('wordpress', 'cms',        'meta',   'contains', 'WordPress',              85),
    ('wordpress', 'cms',        'path',   'exists',   '/wp-login.php',          80),
    ('java',      'language',   'cookie', 'equals',   'JSESSIONID',             70),
    ('spring',    'framework',  'path',   'exists',   '/actuator/health',       75),
    ('django',    'framework',  'cookie', 'equals',   'csrftoken',              60),
    ('django',    'framework',  'cookie', 'equals',   'sessionid',              40);

INSERT INTO tech_nuclei_tags (tech, nuclei_tag) VALUES
    ('nginx',     'nginx'),
    ('apache',    'apache'),
    ('php',       'php'),
    ('wordpress', 'wordpress'),
    ('wordpress', 'wp-plugin'),
    ('java',      'java'),
    ('spring',    'springboot'),
    ('spring',    'spring'),
    ('django',    'django');

INSERT INTO tech_checks (tech, check_id, description) VALUES
    ('spring', 'spring-actuator-env', 'Exposed Spring Boot actuator /env endpoint'),
    ('django', 'django-debug',        'Django DEBUG=True error page exposure'),
    ('php',    'php-lfi',             'PHP local file inclusion via file/page parameters'),
    ('*',      'git-exposed',         'Exposed .git directory'),
    ('*',      'env-exposed',         'Exposed .env file');

-- Techs in one group are mutually exclusive on a single host: confidently
-- detecting one rules out its peers (used to narrow nuclei, never to widen).
INSERT INTO tech_exclusive_groups (tech, group_name) VALUES
    ('wordpress', 'cms'),
    ('drupal',    'cms'),
    ('joomla',    'cms'),
    ('magento',   'cms'),
    ('php',       'backend'),
    ('java',      'backend'),
    ('dotnet',    'backend'),
    ('ruby',      'backend'),
    ('python',    'backend'),
    ('nodejs',    'backend'),
    ('go',        'backend');
