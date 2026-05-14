"""Pure-unittest smoke test that doesn't require pytest. Verifies that the renamed
carvetrace_verify package imports cleanly + the public verifier API surface is reachable."""

import unittest


class CarvetraceVerifyImportTest(unittest.TestCase):

    def test_canonical_preimage_module(self):
        from carvetrace_verify.canonical import preimage
        self.assertTrue(hasattr(preimage, "__name__"))

    def test_owp_parser_module(self):
        from carvetrace_verify.owp import parser
        self.assertTrue(hasattr(parser, "__name__"))

    def test_content_module(self):
        from carvetrace_verify import content
        self.assertTrue(hasattr(content, "__name__"))

    def test_anchor_module(self):
        from carvetrace_verify import anchor
        self.assertTrue(hasattr(anchor, "__name__"))


if __name__ == "__main__":
    unittest.main()
