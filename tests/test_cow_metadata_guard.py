import unittest
from pathlib import Path


class CowMetadataGuardTests(unittest.TestCase):
    def test_missing_sfo_is_rejected_before_publication(self):
        source = (Path(__file__).parents[1] / "src/ps5/worker.c").read_text()
        self.assertNotIn("Physical container has no param.sfo; preserving its original layout", source)
        guard = (
            'if (!enc_sfo_len) {\n'
            '            unlink(img_path);\n'
            '            worker_log(cfg, job_id, "ERROR",\n'
            '                       "Physical container has no recoverable param.sfo; output withheld");\n'
            '            return -1;'
        )
        self.assertIn(guard, source)
        self.assertLess(source.index(guard), source.index("zip_create_from_dir(result_dir, result_zip)", source.index(guard)))


if __name__ == "__main__":
    unittest.main()
