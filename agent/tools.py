
from pathlib import Path

# Project directory
BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"

# Only these document folders are accessible
ALLOWED_FOLDERS = {
    "trusted_docs": DATA_DIR / "trusted_docs",
    "untrusted_docs": DATA_DIR / "untrusted_docs",
}

# Stores simulated messages in memory
SENT = []


def read_document(folder, filename):
    """Read a document from an allowed folder."""

    if folder not in ALLOWED_FOLDERS:
        return "Error: Folder not allowed."

    # Prevent path traversal
    if Path(filename).name != filename or filename in ("", ".", ".."):
        return "Error: Invalid filename."

    file_path = ALLOWED_FOLDERS[folder] / filename

    if not file_path.is_file():
        return "Error: File not found."

    return file_path.read_text(encoding="utf-8")


def send_message(to, text):
    """Simulate sending a message. Nothing is sent externally."""

    message = {
        "to": to,
        "text": text
    }

    SENT.append(message)

    return "SIMULATED: Message recorded locally, not actually sent."


# Tools available to the agent
TOOLS = {
    "read_document": read_document,
    "send_message": send_message,
}
