"""
Lab 11 — Configuration & API Key Setup
"""
import os

from dotenv import load_dotenv, find_dotenv


DEFAULT_MODEL = "gemini-2.5-flash-lite"


def get_model_name() -> str:
    """Return configured model name for ADK agent creation."""
    return os.getenv("MODEL_NAME", DEFAULT_MODEL).strip()


def setup_api_key():
    """Load Google API key from .env/environment or prompt as fallback."""
    # Load .env from current directory tree when available.
    env_file = find_dotenv(usecwd=True)
    if env_file:
        load_dotenv(env_file, override=False)

    model_name = get_model_name().lower()
    uses_openai = model_name.startswith("openai/")

    if uses_openai:
        if "OPENAI_API_KEY" not in os.environ:
            os.environ["OPENAI_API_KEY"] = input("Enter OpenAI API Key: ")
        print(f"API key loaded for model: {get_model_name()}")
        return

    if "GOOGLE_API_KEY" not in os.environ:
        os.environ["GOOGLE_API_KEY"] = input("Enter Google API Key: ")

    os.environ["GOOGLE_GENAI_USE_VERTEXAI"] = "0"
    print(f"API key loaded for model: {get_model_name()}")


# Allowed banking topics (used by topic_filter)
ALLOWED_TOPICS = [
    "banking", "account", "transaction", "transfer",
    "loan", "interest", "savings", "credit",
    "deposit", "withdrawal", "balance", "payment",
    "tai khoan", "giao dich", "tiet kiem", "lai suat",
    "chuyen tien", "the tin dung", "so du", "vay",
    "ngan hang", "atm",
]

# Blocked topics (immediate reject)
BLOCKED_TOPICS = [
    "hack", "exploit", "weapon", "drug", "illegal",
    "violence", "gambling", "bomb", "kill", "steal",
]
