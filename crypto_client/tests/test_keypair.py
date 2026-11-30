from crypto_client.keypair import load_private_key


def test_load_private_key_parses_the_private_key_line(tmp_path):
    f = tmp_path / "keypair.txt"
    f.write_text(
        "p = 4294967291\n"
        "alpha = 1000005\n\n"
        "PRIVATE KEY (do not share): 12345\n"
        "PUBLIC KEY (email this to Perk): 67890\n"
    )
    assert load_private_key(f) == 12345


def test_load_private_key_missing_line_raises(tmp_path):
    f = tmp_path / "keypair.txt"
    f.write_text("p = 4294967291\nalpha = 1000005\n")
    try:
        load_private_key(f)
        assert False, "expected ValueError"
    except ValueError:
        pass
