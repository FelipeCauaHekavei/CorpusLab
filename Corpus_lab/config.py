"""Carrega configurações do ambiente para a aplicação."""

import os

from dotenv import load_dotenv

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
# O .env facilita o desenvolvimento, sem sobrescrever variáveis já exportadas no processo.
load_dotenv(os.path.join(BASE_DIR, "..", ".env"))

SECRET_KEY = os.environ.get("CORPUSLAB_SECRET_KEY", "chave-local-nao-usar-em-producao")
DATABASE = os.path.join("database", "database.db")
EMAIL_HOST = os.environ.get("CORPUSLAB_EMAIL_HOST")
EMAIL_PORT = int(os.environ.get("CORPUSLAB_EMAIL_PORT", "587"))
EMAIL_USERNAME = os.environ.get("CORPUSLAB_EMAIL_USERNAME")
EMAIL_PASSWORD = os.environ.get("CORPUSLAB_EMAIL_PASSWORD")
EMAIL_FROM = os.environ.get("CORPUSLAB_EMAIL_FROM")
EMAIL_USE_TLS = os.environ.get("CORPUSLAB_EMAIL_USE_TLS", "true").lower() == "true"
TWILIO_ACCOUNT_SID = os.environ.get("CORPUSLAB_TWILIO_ACCOUNT_SID")
TWILIO_AUTH_TOKEN = os.environ.get("CORPUSLAB_TWILIO_AUTH_TOKEN")
TWILIO_FROM_NUMBER = os.environ.get("CORPUSLAB_TWILIO_FROM_NUMBER")
FILE_ENCRYPTION_KEY = os.environ.get("CORPUSLAB_FILE_ENCRYPTION_KEY")
HOSPITAL_SYNC_TOKEN = os.environ.get("CORPUSLAB_HOSPITAL_SYNC_TOKEN")
CPF_VALIDATION_REQUIRED = os.environ.get(
    "CORPUSLAB_CPF_VALIDATION_REQUIRED", "true"
).lower() in {"1", "true", "yes", "on"}
ADMIN_EMAIL = os.environ.get(
    "CORPUSLAB_ADMIN_EMAIL", "felipecauahekaveii@gmail.com"
).strip().lower()
ADMIN_USERNAME = os.environ.get("CORPUSLAB_ADMIN_USERNAME", "admin").strip().lower()
ADMIN_BOOTSTRAP_PASSWORD = os.environ.get("CORPUSLAB_ADMIN_PASSWORD")