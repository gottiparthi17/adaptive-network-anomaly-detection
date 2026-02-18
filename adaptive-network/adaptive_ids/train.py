# train.py
import pandas as pd
import joblib
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.metrics import accuracy_score
from xgboost import XGBClassifier

print("[INFO] Loading NSL-KDD dataset...")

# NSL-KDD has NO headers
data = pd.read_csv("data/nsl_kdd.csv", header=None)

# According to NSL-KDD format:
# last column = label
# second last = difficulty level (drop it)

X = data.iloc[:, :-2]   # all features
y = data.iloc[:, -1]    # attack label

# Encode categorical features
for col in X.columns:
    if X[col].dtype == object:
        le = LabelEncoder()
        X[col] = le.fit_transform(X[col])

# Encode labels
label_encoder = LabelEncoder()
y = label_encoder.fit_transform(y)

X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42
)

print("[INFO] Training Random Forest...")
rf = RandomForestClassifier(n_estimators=100, random_state=42)
rf.fit(X_train, y_train)

print("[INFO] Training XGBoost...")
xgb = XGBClassifier(eval_metric="logloss")
xgb.fit(X_train, y_train)

print("[INFO] Training Isolation Forest (Zero-Day)...")
iso = IsolationForest(contamination=0.05, random_state=42)
iso.fit(X_train)

print("[RESULT] RF Accuracy:", accuracy_score(y_test, rf.predict(X_test)))
print("[RESULT] XGB Accuracy:", accuracy_score(y_test, xgb.predict(X_test)))

joblib.dump(rf, "models/rf.pkl")
joblib.dump(xgb, "models/xgb.pkl")
joblib.dump(iso, "models/iso.pkl")

print("[SUCCESS] NSL-KDD models trained and saved.")