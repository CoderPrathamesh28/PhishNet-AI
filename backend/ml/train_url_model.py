
import pandas as pd
import os
import joblib

from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.metrics import classification_report, accuracy_score

# 1. Dataset load karo
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

DATASET_PATH = os.path.join(
    BASE_DIR, "datasets", "url_dataset.csv"
)

df = pd.read_csv(DATASET_PATH)

# 2. Dataset validation
df = df.dropna(subset=["url", "label"])
df["url"] = df["url"].astype(str)
df["label"] = df["label"].astype(int)

X = df["url"]
y = df["label"]

# 3. Training aur testing data
X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.30,
    random_state=42,
    stratify=y
)

# 4. ML Pipeline
model = Pipeline([
    (
        "tfidf",
        TfidfVectorizer(
            analyzer="char",
            ngram_range=(3, 5)
        )
    ),
    (
        "classifier",
        LogisticRegression(max_iter=1000)
    )
])

# 5. Model training
model.fit(X_train, y_train)

# 6. Model evaluation
predictions = model.predict(X_test)

print("URL Phishing Detection Model")
print("--------------------------------")
print("Accuracy:", accuracy_score(y_test, predictions))

print("\nClassification Report:")
print(
    classification_report(
        y_test,
        predictions,
        zero_division=0
    )
)

# 7. Model save karo
MODEL_PATH = os.path.join(
    BASE_DIR, "url_phishing_model.joblib"
)

joblib.dump(model, MODEL_PATH)

print("\nModel saved successfully at:", MODEL_PATH)
