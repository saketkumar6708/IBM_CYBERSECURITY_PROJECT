import re
import nltk
from nltk.corpus import stopwords
from nltk.stem import WordNetLemmatizer

for resource, path in [
    ("stopwords", "corpora/stopwords"),
    ("wordnet", "corpora/wordnet"),
    ("omw-1.4", "corpora/omw-1.4"),
]:
    try:
        nltk.data.find(path)
    except LookupError:
        try:
            nltk.download(resource, quiet=True)
        except Exception:
            pass

try:
    STOP_WORDS = set(stopwords.words("english"))
except Exception:
    STOP_WORDS = {"the", "is", "at", "which", "on", "a", "an", "and", "or", "to", "in", "for", "of", "with"}

try:
    LEMMATIZER = WordNetLemmatizer()
except Exception:
    LEMMATIZER = None


def preprocess_email_text(text: str) -> str:
    if not text:
        return ""
    cleaned = str(text).lower()
    cleaned = re.sub(r"<[^>]+>", " ", cleaned)
    cleaned = re.sub(r"https?://\S+|www\.\S+", " url_token ", cleaned)
    cleaned = re.sub(r"[\w.+-]+@[\w-]+\.[\w.-]+", " email_token ", cleaned)
    cleaned = re.sub(r"[^a-z0-9_\s]", " ", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()

    tokens = []
    for tok in cleaned.split():
        if tok in STOP_WORDS and tok not in {"url_token", "email_token"}:
            continue
        if LEMMATIZER and tok not in {"url_token", "email_token"}:
            try:
                tok = LEMMATIZER.lemmatize(tok)
            except Exception:
                pass
        tokens.append(tok)
    return " ".join(tokens)
