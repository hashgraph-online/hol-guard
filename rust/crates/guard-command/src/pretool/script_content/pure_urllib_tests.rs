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

/// `socket.gethostname()` reads the local host name and opens no connection,
/// so a `socket` imported only for it names no client. Without a dynamic
/// lookup it is no network use either; beside one it still counts for
/// [`python_network`], since the loaded module could then be reached by a
/// computed name. Any other use of `socket` is still network.
#[test]
fn a_socket_used_only_for_the_host_name_names_no_client() {
    use super::super::python_names_network;
    for code in [
        "import socket\nprint(socket.gethostname())\n",
        "def f():\n    import socket\n    return socket.gethostname()\n",
        "import socket\nlabel = f'{socket.gethostname()}-x'\n",
        "import socket\nlabel = f\"{ {} or socket.gethostname()}\"\n",
        "import os\nimport socket  # host label\nh = socket.gethostname() or 'x'\n",
        "x = 1; import socket\nh = socket.gethostname()\n",
    ] {
        assert!(!python_network(code), "{code:?}");
        assert!(!python_names_network(code), "{code:?}");
    }
    for code in [
        "import socket\nh = socket.gethostname()\nv = getattr(o, a)\n",
        "import socket\nh = socket.gethostname()\nimport urllib.parse\nv = getattr(o, a)\n",
    ] {
        assert!(python_network(code), "{code:?}");
        assert!(!python_names_network(code), "{code:?}");
    }
    for code in [
        "import socket\n",
        "import socket\nlabel = \"socket.gethostname(\"\n",
        "import socket\nlabel = '''\nsocket.gethostname(\n'''\n",
        "import socket\n# socket.gethostname()\n",
        "import socket\nif\"{socket.gethostname()}\": pass\n",
        "import socket\nlabel = f\"{'{'}socket.gethostname(\"\n",
        "import socket\nlabel = f\"{{socket.gethostname()}}\"\n",
        "import socket\nprint('gethostname')\n",
        "import socket\nsocket.create_connection(('h', 80))\n",
        "import socket\nh = socket.gethostname()\ns = socket.socket()\n",
        "import socket as s\nh = s.gethostname()\n",
        "from socket import gethostname\n",
        "import os, socket\nh = socket.gethostname()\n",
        "import socket\nf = socket.gethostname\n",
        "import socket\nh = socket.gethostname()\nfrom urllib.request import urlopen\n",
    ] {
        assert!(python_network(code), "{code:?}");
        assert!(python_names_network(code), "{code:?}");
    }
}

/// `boltons.urlutils` imports `socket` only for `AF_INET`, `AF_INET6` and
/// `inet_pton`, to tell IPv6 hosts apart; a doctest that called into it was
/// held for review as a script that uses the network. Address family
/// constants and address conversions open no connection, so `socket` used
/// only for them names no client. Any other use still counts, and so does a
/// `from socket import` of a pure name the code never uses.
#[test]
fn a_socket_used_only_for_address_helpers_names_no_client() {
    use super::super::python_names_network;
    for code in [
        "import socket\nprint(socket.inet_pton(socket.AF_INET6, '::1'))\n",
        concat!(
            "import re\nimport socket\n\n",
            "try:\n    from socket import inet_pton\nexcept ImportError:\n",
            "    def inet_pton(family, host):\n        raise ValueError(host)\n\n",
            "def parse_host(host):\n",
            "    \"\"\"Parse a host.\n\n    >>> parse_host('[::1]') == (socket.AF_INET6, '::1')\n",
            "    True\n\n    Uses :mod:`socket` constants.\n    \"\"\"\n",
            "    if ':' in host:\n        inet_pton(socket.AF_INET6, host)\n",
            "        return socket.AF_INET6, host\n",
            "    return socket.AF_INET, host\n",
        ),
        "from socket import inet_aton\nprint(inet_aton('127.0.0.1'))\n",
        "from socket import (\n    AF_INET,\n    inet_ntop,\n)\nprint(inet_ntop(AF_INET, b'\\x7f\\0\\0\\1'))\n",
        "import socket\nfamily = socket.AF_UNSPEC  # any family\n",
        "import socket\nprint(socket.inet_pton (socket.AF_INET6, '::1'))\n",
        "from socket import inet_aton\nsocket_timeout = 1\nprint(inet_aton('127.0.0.1'))\n",
        "\"\"\"Parse addresses.\"\"\"\nfrom socket import (\n    inet_aton,  # IPv4 parser\n)\nprint(inet_aton('127.0.0.1'))\n",
        "from socket import inet_aton\nprint(inet_aton ('127.0.0.1'))\n",
    ] {
        assert!(!python_network(code), "{code:?}");
        assert!(!python_names_network(code), "{code:?}");
    }
    for code in [
        "from socket import inet_pton\n",
        "from socket import inet_pton as p\nprint(p(2, '::1'))\n",
        "from socket import inet_pton, socket\nprint(inet_pton(2, '1.2.3.4'))\n",
        "import socket\nf = socket.inet_pton\n",
        "import socket\nh = socket.AF_INET\ns = socket.socket(socket.AF_INET)\n",
        "import socket\nsocket.inet_pton(socket.AF_INET, h)\nsocket.getaddrinfo(h, 80)\n",
        "import socket\nh = socket.AF_INET6\nv = getattr(o, a)\n",
    ] {
        let named = !code.contains("getattr");
        assert!(python_network(code), "{code:?}");
        assert_eq!(python_names_network(code), named, "{code:?}");
    }
    // Socket code in a string a runner executes, in any spelling, a pure name
    // passed around as a value, a name already spelled like the rename, and
    // any mention other than the prose `` `socket` `` keep counting.
    for code in [
        concat!(
            "import socket\nimport timeit\nsocket.gethostname()\n",
            "timeit.timeit(\"socket.socket().connect(('127.0.0.1', 80))\", ",
            "setup=\"import socket\", number=1)\n",
        ),
        "import socket\nimport timeit\nsocket.gethostname()\ntimeit.timeit('s.connect(a)', setup='from socket import socket as s')\n",
        "from socket import inet_aton, inet_ntoa\npacked = inet_aton('127.0.0.1')\ncallback = inet_ntoa\n",
        "from socket import inet_aton, inet_ntoa\npacked = inet_aton('127.0.0.1')\n",
        "import socket\nimport socket_pure\nprint(socket.gethostname())\n",
        "import socket\nfrom socket import inet_ntoa\nfamily = socket.AF_INET\ncallback = inet_ntoa\n",
        "import socket\nfrom socket import inet_aton\nprint(inet_aton('127.0.0.1'))\n",
        concat!(
            "import socket\nimport timeit\nsocket.gethostname()\n",
            "timeit.timeit(\"\"\"\nimport socket\n(socket).socket().connect(('127.0.0.1', 80))\n\"\"\")\n",
        ),
        concat!(
            "import socket\nimport timeit\nsocket.gethostname()\n",
            "timeit.timeit(\"\"\"\nimport socket\n(socket\n.socket)().connect(('127.0.0.1', 80))\n\"\"\")\n",
        ),
        "\"\"\"Unlike socket.create_connection, this parses.\"\"\"\nimport socket\nprint(socket.inet_aton('1.2.3.4'))\n",
    ] {
        assert!(python_network(code), "{code:?}");
    }
}
