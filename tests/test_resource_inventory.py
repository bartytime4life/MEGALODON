from tools.resource_inventory import references


def test_reference_locations_keep_no_source_text():
    example = "Thread(target=example)\nsetTimeout(refresh, 2000)\nStart-Sleep 10\nINSERT INTO x\n"
    assert references(example) == {"worker": [1], "timer": [2], "delay": [3], "storage": [4]}
    assert references("do_nothing()") == {}
