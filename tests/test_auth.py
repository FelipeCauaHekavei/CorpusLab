import os
import tempfile
import unittest

from Corpus_lab.app import create_app


class AuthFlowTestCase(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.temp_dir.name, "test_database.db")
        self.app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "teste",
                "DATABASE": self.db_path,
            }
        )
        self.client = self.app.test_client()

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_register_and_login_flow(self):
        response = self.client.post(
            "/cadastro",
            data={"nome": "Ana", "email": "ana@email.com", "senha": "123456"},
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Cadastro realizado", response.data)

        response = self.client.post(
            "/login",
            data={"email": "ana@email.com", "senha": "123456"},
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Login realizado", response.data)


if __name__ == "__main__":
    unittest.main()
