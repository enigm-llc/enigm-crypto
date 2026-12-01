import unittest
from pathlib import Path

import generate_vectors


class Vectors(unittest.TestCase):
    def test_committed_vectors_match_the_implementation(self):
        stored = Path(generate_vectors.__file__).parent / "vectors" / "ec-pqai-v1.json"
        self.assertEqual(stored.read_text(), generate_vectors.build())


if __name__ == "__main__":
    unittest.main()
