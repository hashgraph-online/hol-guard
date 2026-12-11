use super::super::python_network;

/// Importing `urllib.parse` or `urllib.error` opens no connection, so a
/// script that only parses URLs (as `jinja2.utils` does) is not treated as
/// one that uses the network.
#[test]
fn the_parse_only_parts_of_urllib_are_not_network() {
    for code in [
        "import urllib.parse\nprint(1)\n",
        "import urllib.parse as up\nprint(up.quote('a b'))\n",
        "from urllib.parse import quote, urlparse\n",
        "from urllib.error import URLError\n",
        "from urllib import parse\nprint(parse.quote('a'))\n",
        "from urllib import parse as p, error\n",
        "from urllib import (parse,)\n",
        "import os, urllib.parse\nurllib.parse.quote('a')\n",
        "x = 1; import urllib.parse\n",
        "from urllib import (\n    parse,\n    error as e,\n)\n",
        "if True: from urllib import parse\n",
        "from urllib import parse; from urllib import error\n",
        "from urllib import parse  # quoting\n",
        "import re, urllib.parse\nre.compile(r'\\d+')\n",
        "from urllib.parse import quote\n\nif __name__ == '__main__':\n    print(quote(__file__))\n",
    ] {
        assert!(!python_network(code), "{code:?}");
    }
}

/// Any other part of `urllib`, or a name `urllib` left after the parse-only
/// parts are set aside, still counts: another module may have loaded
/// `urllib.request`, and the script can reach it by name.
#[test]
fn the_rest_of_urllib_is_still_network() {
    for code in [
        "import urllib\n",
        "import urllib.request\n",
        "import urllib.parse, urllib.request\n",
        "from urllib import request\n",
        "from urllib import parse, request\n",
        "from urllib.request import urlopen\n",
        "import urllib.robotparser\n",
        "import urllib.parse\nimport xml.sax.saxutils\nurllib.request.urlopen('http://x')\n",
        "import urllib.parse\ngetattr(urllib, 'request')\n",
        "import urllib.parse\nimport socket\n",
        "import urllib.parse\nimport http.client\n",
        "import xml.sax.saxutils\nu = __import__('urllib.parse')\nu.request.urlopen('https://x')\n",
        "import importlib, xml.sax.saxutils\nimportlib.import_module('urllib.parse')\n",
        "import urllib.parse, sys\nsys.modules['url' + 'lib.request']\n",
        "import urllib.parse as p\nm = vars(p)\n",
        "from urllib import (\n    parse,\n    request,\n)\n",
        "if True: from urllib import parse, request\n",
        "import urllib.parse, runpy\nrunpy.run_module('url' + 'lib.request')\n",
        "import urllib.parse, pkgutil\npkgutil.resolve_name('url' + 'lib.request')\n",
        "import urllib.parse\nc = compile('import url' + 'lib.request', 'x', 'exec')\n",
        "import urllib.parse\nc = print.__self__.compile('import url' + 'lib.request', 'x', 'exec')\n",
        "import urllib.parse, re as r\nc = r.compile('import url' + 'lib.request', 'x', 'exec')\n",
        "import urllib.parse, xml.sax.saxutils as s\nu = s.__getattribute__('url' + 'lib')\n",
        "import urllib.parse, operator, xml.sax.saxutils as s\nu = operator.attrgetter('url' + 'lib')(s)\n",
        "import urllib.parse, inspect, xml.sax.saxutils as s\nm = dict(inspect.getmembers(s))\n",
        "import urllib.parse, xml.sax.saxutils as s\nfrom inspect import getattr_static as g\nu = g(s, 'url' + 'lib')\n",
        "import urllib.parse, xml.sax.saxutils as s\nfrom inspect import getmembers_static\nm = getmembers_static(s)\n",
        "import urllib.parse, pydoc\nf = pydoc.locate('url' + 'lib.request.urlopen')\n",
        "import urllib.parse, pickle\npickle.loads(data)\n",
        "import urllib.parse, xml.sax.saxutils as s\nu = s.quoteattr.__globals__['url' + 'lib']\n",
        "import urllib.parse\nfor c in ().__class__.__base__.__subclasses__(): pass\n",
        "import urllib.parse, xml.sax.saxutils as s\nu = \u{ff47}\u{ff45}\u{ff54}attr(s, 'url' + 'lib')\n",
    ] {
        assert!(python_network(code), "{code:?}");
    }
}

/// Where a program runs is decided on the clients it names. The parse-only
/// parts of `urllib` name none even beside a dynamic lookup, which only
/// [`python_network`] counts; any other `urllib` mention is still named.
#[test]
fn a_dynamic_lookup_beside_parse_only_urllib_names_no_client() {
    use super::super::python_names_network;
    for code in [
        "from urllib.parse import quote_from_bytes\nm = __import__(name, None, None, [obj])\n",
        "from urllib.parse import quote\nv = getattr(obj, attr)\n",
        "import urllib.parse, xml.sax.saxutils as s\nu = s.quoteattr.__globals__['url' + 'lib']\n",
    ] {
        assert!(python_network(code), "{code:?}");
        assert!(!python_names_network(code), "{code:?}");
    }
    for code in [
        "from urllib.parse import quote\nfrom urllib.request import urlopen\nv = getattr(o, a)\n",
        "import urllib.parse\ngetattr(urllib, 'request')\n",
        "import xml.sax.saxutils\nu = __import__('urllib')\n",
        "import socket\nv = getattr(o, a)\n",
    ] {
        assert!(python_names_network(code), "{code:?}");
    }
}
