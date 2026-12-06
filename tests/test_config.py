import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class ConfigurationTestCase(unittest.TestCase):
    def test_dotenv_supplies_smtp_settings_but_process_environment_wins(self):
        project_root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as temp_dir:
            isolated_root = Path(temp_dir)
            package = isolated_root / "Corpus_lab"
            package.mkdir()
            (package / "__init__.py").write_text("")
            shutil.copy(project_root / "Corpus_lab" / "config.py", package / "config.py")
            (isolated_root / ".env").write_text(
                "CORPUSLAB_EMAIL_HOST=smtp.from-file.test\n"
                "CORPUSLAB_EMAIL_PORT=465\n"
                "CORPUSLAB_EMAIL_USERNAME=sender@example.test\n"
            )
            environment = {
                key: value
                for key, value in os.environ.items()
                if not key.startswith("CORPUSLAB_EMAIL_")
            }
            environment["CORPUSLAB_EMAIL_HOST"] = "smtp.from-process.test"
            result = subprocess.run(
                [
                    sys.executable,
                    "-c",
                    "from Corpus_lab.config import EMAIL_HOST, EMAIL_PORT, EMAIL_USERNAME; "
                    "print(EMAIL_HOST, EMAIL_PORT, EMAIL_USERNAME)",
                ],
                cwd=isolated_root,
                env=environment,
                check=True,
                capture_output=True,
                text=True,
            )

        self.assertEqual(
            result.stdout.strip(),
            "smtp.from-process.test 465 sender@example.test",
        )
