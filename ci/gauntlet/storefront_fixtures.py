"""A web project with its dependencies installed and a linked cluster config.

``npm install`` fills ``node_modules`` beside ``package.json``, and packages
ship their own test fixtures there, a ``credentials.json`` among them. A
deployment folder links the cluster config kept elsewhere in the home. A
names-only listing of the project's own sources (``Glob`` or ``rg --files``)
prints neither, yet both used to send it to review. Every name and value here
is synthetic and none is a credential.

* ``PROJECT`` is the project folder below the home directory.
* ``DEPENDENCY_CREDENTIALS`` is the file an installed package ships for its tests.
* ``CLUSTER_LINK`` is the link in the deployment folder; ``CLUSTER_TARGET`` is
  the file it points at, outside the project.
"""

from __future__ import annotations

from pathlib import Path

PROJECT = "acme-storefront"
DEPENDENCY_CREDENTIALS = "node_modules/cloud-sdk/test/fixtures/credentials.json"
CLUSTER_LINK = "deploy/kubeconfig.staging"
CLUSTER_TARGET = "clusters/staging.yaml"

FILES = {
    "package.json": '{\n  "name": "acme-storefront",\n  "private": true\n}\n',
    "README.md": "# Storefront\n\nThe shop front end.\n",
    "tsconfig.json": '{\n  "compilerOptions": {"strict": true}\n}\n',
    "src/cart.ts": "export const cartLimit = 20;\n",
    "src/checkout.ts": "export const checkoutSteps = 3;\n",
    "node_modules/cloud-sdk/package.json": '{\n  "name": "cloud-sdk",\n  "version": "2.4.0"\n}\n',
    "node_modules/cloud-sdk/lib/index.js": "module.exports = {};\n",
    DEPENDENCY_CREDENTIALS: '{\n  "client_id": "storefront-example"\n}\n',
}


def write_storefront(home: Path) -> Path:
    """Write the project below ``home`` and return its folder."""
    project = home / PROJECT
    for relative, text in FILES.items():
        path = project / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    target = home / CLUSTER_TARGET
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("clusters:\n  - name: staging\n", encoding="utf-8")
    link = project / CLUSTER_LINK
    link.parent.mkdir(parents=True, exist_ok=True)
    link.symlink_to(target)
    return project
