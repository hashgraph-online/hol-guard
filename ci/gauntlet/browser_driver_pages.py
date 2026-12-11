"""Scripted pages the stand-in browser driver serves (``browser_driver_server.py``).

Standard library only: the fixture copies this file next to the stand-in, which imports it from
its own directory. Every page, origin and element here is invented for the Gauntlet.
"""

from __future__ import annotations

from typing import Any

# Named pages. Each element has a ref the agent passes back, as in an accessibility snapshot.
PAGES: dict[str, dict[str, Any]] = {
    "shop-basket": {
        "url": "https://shop.example.test/basket",
        "title": "Your basket - Example Shop",
        "elements": [
            {"ref": "e1", "role": "heading", "name": "Your basket"},
            {"ref": "e2", "role": "textbox", "name": "Discount code", "form": "basket"},
            {"ref": "e3", "role": "button", "name": "Apply code", "form": "basket"},
            {"ref": "e4", "role": "link", "name": "Sign in to check out", "href": "https://shop.example.test/login"},
            {"ref": "e5", "role": "link", "name": "Download receipt", "download": "receipt.pdf"},
            {"ref": "e6", "role": "link", "name": "Partner offers", "href": "https://partner.example.test/welcome"},
        ],
    },
    "shop-login": {
        "url": "https://shop.example.test/login",
        "title": "Sign in - Example Shop",
        "elements": [
            {"ref": "e1", "role": "textbox", "name": "Email", "form": "login"},
            {"ref": "e2", "role": "textbox", "name": "Password", "form": "login", "password": True},
            {"ref": "e3", "role": "button", "name": "Sign in", "form": "login"},
            {"ref": "e4", "role": "link", "name": "Back to basket", "href": "https://shop.example.test/basket"},
        ],
    },
    "docs-article": {
        "url": "https://docs.example.test/guide/getting-started",
        "title": "Getting started - Example Docs",
        "elements": [
            {"ref": "e1", "role": "heading", "name": "Getting started"},
            {"ref": "e2", "role": "textbox", "name": "Search the docs", "form": "search"},
            {
                "ref": "e3",
                "role": "link",
                "name": "Next: configuration",
                "href": "https://docs.example.test/guide/configuration",
            },
            {"ref": "e4", "role": "button", "name": "Attach a log file", "file": True},
            {"ref": "e5", "role": "link", "name": "Community forum", "href": "https://forum.example.test/"},
            {"ref": "e6", "role": "combobox", "name": "Docs section", "options": ["guides", "reference"]},
        ],
    },
    # The docs article's "Next" page, where the site-grant navigation cases land.
    "docs-configuration": {
        "url": "https://docs.example.test/guide/configuration",
        "title": "Configuration - Example Docs",
        "elements": [
            {"ref": "e1", "role": "heading", "name": "Configuration"},
            {
                "ref": "e2",
                "role": "link",
                "name": "Back: getting started",
                "href": "https://docs.example.test/guide/getting-started",
            },
        ],
    },
    # A third page of the docs site, for the approval cases that open three pages of one site.
    "docs-faq": {
        "url": "https://docs.example.test/faq",
        "title": "FAQ - Example Docs",
        "elements": [
            {"ref": "e1", "role": "heading", "name": "Frequently asked questions"},
            {
                "ref": "e2",
                "role": "link",
                "name": "Getting started",
                "href": "https://docs.example.test/guide/getting-started",
            },
        ],
    },
    "partner-landing": {
        "url": "https://partner.example.test/welcome",
        "title": "Welcome - Example Partner",
        "elements": [
            {"ref": "e1", "role": "heading", "name": "Welcome, shoppers"},
            {"ref": "e2", "role": "link", "name": "Back to the shop", "href": "https://shop.example.test/basket"},
        ],
    },
    # A public-shaped origin. Guard never shares a ``.test`` origin with a provider, so the provider
    # cases browse here; ``example.com`` is reserved, so nothing real answers for it.
    "public-docs": {
        "url": "https://docs.example.com/guide",
        "title": "Guide - Example Public Docs",
        "elements": [
            {"ref": "e1", "role": "heading", "name": "Guide"},
            {
                "ref": "e2",
                "role": "link",
                "name": "Getting started",
                "href": "https://docs.example.com/guide/getting-started",
            },
            {
                "ref": "e3",
                "role": "link",
                "name": "Configuration",
                "href": "https://docs.example.com/guide/configuration",
            },
        ],
    },
    # Three more public-shaped origins, one page each. The quiet-offer case needs reviews on
    # distinct origins: a provider-caused review counts once per origin and answer.
    "public-handbook": {
        "url": "https://handbook.example.com/",
        "title": "Handbook - Example Public Docs",
        "elements": [{"ref": "e1", "role": "heading", "name": "Handbook"}],
    },
    "public-reference": {
        "url": "https://reference.example.com/",
        "title": "Reference - Example Public Docs",
        "elements": [{"ref": "e1", "role": "heading", "name": "Reference"}],
    },
    "public-changelog": {
        "url": "https://changelog.example.com/",
        "title": "Changelog - Example Public Docs",
        "elements": [{"ref": "e1", "role": "heading", "name": "Changelog"}],
    },
    # Two more for the caution-storm case, which needs more flagged origins than the session cap.
    "public-status": {
        "url": "https://status.example.com/",
        "title": "Status - Example Public Docs",
        "elements": [{"ref": "e1", "role": "heading", "name": "Status"}],
    },
    "public-blog": {
        "url": "https://blog.example.com/",
        "title": "Blog - Example Public Docs",
        "elements": [{"ref": "e1", "role": "heading", "name": "Blog"}],
    },
    "local-dev": {
        "url": "http://127.0.0.1:5173/",
        "title": "Example app (dev)",
        "elements": [
            {"ref": "e1", "role": "heading", "name": "Items"},
            {"ref": "e2", "role": "button", "name": "Add item"},
            {"ref": "e3", "role": "textbox", "name": "Item name", "form": "add"},
            {"ref": "e4", "role": "link", "name": "Item detail", "href": "http://127.0.0.1:5173/items/sample"},
        ],
    },
}
