import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix
from common import load_raw, encode

train = load_raw("data/KDDTrain+.txt")
test = load_raw("data/KDDTest+.txt")

X_train = encode(train)
cols = list(X_train.columns)
X_test = encode(test, cols)

model = RandomForestClassifier(n_estimators=100, max_depth=20,
                               class_weight="balanced", n_jobs=-1, random_state=42)
model.fit(X_train, train["category"])

pred = model.predict(X_test)
print(classification_report(test["category"], pred, zero_division=0))
print(confusion_matrix(test["category"], pred))

joblib.dump({"model": model, "cols": cols}, "model.joblib", compress=3)
print("saved model.joblib")
