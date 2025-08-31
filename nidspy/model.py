import pandas as pd
from sklearn.ensemble import IsolationForest
import joblib

def train_isolation_forest(csv_path, out_model, logger):
    df = pd.read_csv(csv_path)
    model = IsolationForest(n_estimators=200, contamination='auto', random_state=42)
    model.fit(df.values)
    joblib.dump(model, out_model)
    logger.info(f"Saved model to {out_model}")

def load_model(path):
    if not path:
        return None
    return joblib.load(path)
