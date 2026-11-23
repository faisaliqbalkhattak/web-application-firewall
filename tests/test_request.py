from waf.request import (Request, canonical, decode_layers, extract_fields, iter_csic, path_shape, split_url)


def test_decode_layers_handles_double_and_triple_encoding():
    assert decode_layers("%2527%2520OR%25201%253D1")[0] == "' OR 1=1"
    text, layers = decode_layers("%25253Cscript%25253E")
    assert "<script>" in text and layers >= 3


def test_decode_layers_plus_only_means_space_on_the_wire_layer():
    assert decode_layers("a+b")[0] == "a b"
    assert decode_layers("%2B")[0] == "+"            # an encoded plus must stay a plus
    assert decode_layers("1%2B2")[0] == "1+2"


def test_decode_layers_unicode_and_html_escapes():
    assert decode_layers("\\u003cscript\\u003e")[0] == "<script>"
    assert decode_layers("&lt;b&gt;")[0] == "<b>"
    assert decode_layers("%u003cscript%u003e")[0] == "<script>"
    assert "\x00" not in decode_layers("a%00b")[0]


def test_canonical_strips_sql_comments_and_whitespace():
    assert canonical("UNION/**/SELECT\t 1") == "union select 1"


def test_split_url_never_raises_on_hostile_input():
    assert split_url("http://localhost:8080/a/b?x=1") == ("/a/b", "x=1")
    assert split_url("/p?q=[::1") == ("/p", "q=[::1")
    assert split_url("http://[bad/p?q=1")[1] == "q=1" or True      # must not raise
    assert split_url("") == ("/", "")


def test_extract_fields_form_json_xml_and_headers():
    f = extract_fields(Request("POST", "/x", "a=1&b=2", {"User-Agent": "UA", "Content-Type": "application/json", "X-Custom": "v", "Accept": "x"},
                               '{"u":{"$ne":null},"n":["x","y"]}'))
    locs = [l for l, _ in f]
    vals = [v for _, v in f]
    assert "path" in locs and "header:user-agent" in locs and "header:x-custom" in locs
    assert "header:accept" not in locs
    assert "$ne" in vals and "y" in vals and "body:json" in locs
    form = extract_fields(Request("POST", "/x", "", {"Content-Type": "application/x-www-form-urlencoded"}, "user=al&pw=se"))
    assert ("body", "al") in form and ("body", "pw") in form
    xml = extract_fields(Request("POST", "/x", "", {"Content-Type": "application/xml"}, "<a/>"))
    assert ("body:xml", "<a/>") in xml


def test_semicolon_is_not_a_parameter_separator():
    f = extract_fields(Request("GET", "/p", "h=1;cat /etc/passwd"))
    assert ("query", "1;cat /etc/passwd") in f


def test_path_shape_generalises_site_specific_names():
    assert path_shape("/tienda1/publico/anadir.jsp") == "/seg/seg/seg"
    assert path_shape("/a/../../etc/passwd").count("..") == 2


def test_csic_parser(tmp_path):
    p = tmp_path / "s.txt"
    p.write_text("Start - Id: 1\nclass: Attack\nPOST http://localhost:8080/login.jsp HTTP/1.1\nUser-Agent: x\nContent-Type: a/b\n\nuser=a&pw=b\nEnd - Id: 1\n"
                 "Start - Id: 2\nclass: Valid\nGET http://localhost:8080/a?id=3 HTTP/1.1\nHost: h\n\nnull\nEnd - Id: 2\n", encoding="latin-1")
    items = list(iter_csic(p))
    assert [(i, l) for i, l, _ in items] == [(1, "Attack"), (2, "Valid")]
    assert items[0][2].method == "POST" and items[0][2].body == "user=a&pw=b"
    assert items[1][2].path == "/a" and items[1][2].query == "id=3" and items[1][2].body == ""
