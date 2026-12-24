from dotenv import load_dotenv

# Load .env before any submodule reads its settings at import time.
load_dotenv()


def main() -> None:
    print("Hello from llm-security-gateway!")
