"""Source that keeps settings templates and token references in strings.

Test helpers keep a whole ``.env`` template in one string, with an escaped
line break between settings and the credentials left empty, and release notes
show the ``.npmrc`` line inside an inline code span. The post-tool output scan
used to read the empty setting, the template constant named for its
credentials and the code-span reference as leaked tokens. The file is
synthetic and holds no credential.
"""

from __future__ import annotations

TEMPLATE_PATH = "tests/env_template_fixtures.py"

# Raw, so the written file spells each escaped break exactly as here.
TEMPLATE_SOURCE = r'''"""Settings templates for the configuration loader tests.

Release workflows write ``//registry.npmjs.org/:_authToken=${NPM_TOKEN}``
into ``.npmrc`` inside a quoted ``echo``.
"""

EMPTY_CREDENTIALS = "API_BASE_URL=http://127.0.0.1:3000\nAPI_TOKEN=\nNODE_ENV=development\nSESSION_SECRET=\n"
MINIMAL = "API_TOKEN=\nNODE_ENV=test\n"
'''

SOURCES = {TEMPLATE_PATH: TEMPLATE_SOURCE}
