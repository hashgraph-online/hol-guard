"""A setup guide that names each credential with an angle-bracket description.

Guides write the value a reader must supply as ``<your database password>``.
The post-tool output scan stopped the value at the first space, read
``<your`` as a credential, and withheld the guide from the agent. The file
holds descriptions only, never a value.
"""

from __future__ import annotations

GUIDE_PATH = "portal/docs/setup.md"

GUIDE_TEXT = """\
# Local setup

1. Copy the template and fill in each value:

    export DATABASE_PASSWORD=<your database password>
    export API_TOKEN="<token from the dashboard>"

2. Seed the admin account with
   `configure(enabled=True, admin_password=<a locally generated value>, retries=3)`.
"""

SOURCES = {GUIDE_PATH: GUIDE_TEXT}
