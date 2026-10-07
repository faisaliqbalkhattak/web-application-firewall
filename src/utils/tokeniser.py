import tensorflow as tf
from pathlib import Path
import pickle

class URLTokenizer:
    def __init__(self, max_len=512, vocab_size=128):
        self.max_len = max_len
        self.vocab_size = vocab_size
        self.tokenizer = tf.keras.preprocessing.text.Tokenizer(
            num_words=vocab_size,
            char_level=True,
            oov_token='<OOV>'
        )
        self.vocab_path = Path("models/tokenizer.pkl")

    def fit(self, texts):
        """Fit tokenizer on a list of texts."""
        self.tokenizer.fit_on_texts(texts)
        with open(self.vocab_path, "wb") as f:
            pickle.dump(self.tokenizer, f)

    def load(self):
        """Load tokenizer from file."""
        if self.vocab_path.exists():
            with open(self.vocab_path, "rb") as f:
                self.tokenizer = pickle.load(f)
        else:
            raise FileNotFoundError("Tokenizer not found. Run fit first.")

    def texts_to_sequences(self, texts):
        """Convert texts to sequences."""
        seqs = self.tokenizer.texts_to_sequences(texts)
        return tf.keras.preprocessing.sequence.pad_sequences(
            seqs, maxlen=self.max_len, padding="post", truncating="post"
        )