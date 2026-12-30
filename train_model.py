"""Train and honestly test the attack model (LightGBM) on CSE-CIC-IDS2018.

  python train_model.py kfold      10-fold check on the 80% training part
  python train_model.py final      train on the 80%, test once on the untouched 20%, save

Order matters: split 80/20 first, then balance only the rows used for training. The model
only uses features that live traffic reproduces correctly (models/feature_match.csv, made
by match_features.py).
"""

import use_venv  # noqa: F401  (restarts with the project's .venv Python if needed)
import argparse
import warnings
import json
from datetime import date

import lightgbm as lgb
import numpy as np
import pandas as pd
from sklearn.metrics import classification_report, confusion_matrix, f1_score
from sklearn.model_selection import StratifiedKFold, train_test_split

from prepare_data import CANDIDATES, CLEAN, ROOT

MODELS = ROOT / "models"
MATCH_NEEDED = 0.95       # keep a feature if at least this share of flows match the dataset
MAX_PER_CLASS = 400_000   # balance: use at most this many training rows of one class
MIN_PER_CLASS = 20_000    # balance: rare classes get extra weight up to this many rows
THREADS = 32              # this computer is shared, so leave most cores free
SEED = 42
warnings.filterwarnings("ignore", message="The argument .eval_set. is deprecated")
TEST_SHARE = 0.20
FOLDS = 10

# These reveal which computer made the traffic (its network settings), not what it did.
# In this dataset all attacks came from a few machines, so they would be a shortcut.
FINGERPRINTS = ["Fwd Seg Size Min", "Init Fwd Win Byts", "Init Bwd Win Byts"]


def choose_features() -> list[str]:
    match = pd.read_csv(MODELS / "feature_match.csv", index_col="feature")["worst"]
    # Protocol and the packet counts identify the flow in the match test, so they agree.
    match = match.reindex(CANDIDATES).fillna(1.0)
    keep = [f for f in CANDIDATES if match[f] >= MATCH_NEEDED and f not in FINGERPRINTS]
    print(f"Using {len(keep)} features. Left out because live numbers differ: "
          f"{[f for f in CANDIDATES if match[f] < MATCH_NEEDED]}")
    return keep


def balance(labels: pd.Series) -> tuple[np.ndarray, np.ndarray]:
    """Row numbers to train on, and a weight for each (training part only)."""
    rng = np.random.default_rng(SEED)
    rows, weights = [], []
    for name in labels.cat.categories:
        index = np.flatnonzero(labels == name)
        if len(index) > MAX_PER_CLASS:
            index = rng.choice(index, MAX_PER_CLASS, replace=False)
        # At most 20x, so a handful of rare rows cannot dominate.
        weight = min(max(MIN_PER_CLASS / len(index), 1), 20)
        rows.append(index)
        weights.append(np.full(len(index), weight))
    return np.concatenate(rows), np.concatenate(weights)


def fit(x, y, weights=None) -> lgb.LGBMClassifier:
    """Train; a slice of the training data decides when to stop."""
    x_fit, x_stop, y_fit, y_stop, w_fit, w_stop = train_test_split(
        x, y, weights, test_size=0.1, stratify=y, random_state=SEED)
    model = lgb.LGBMClassifier(
        n_estimators=600, learning_rate=0.08, num_leaves=63, min_child_samples=50,
        subsample=0.8, subsample_freq=1, colsample_bytree=0.8, reg_lambda=1.0,
        n_jobs=THREADS, random_state=SEED, verbose=-1)
    model.fit(x_fit, y_fit, sample_weight=w_fit, eval_set=[(x_stop, y_stop)],
              eval_sample_weight=[w_stop], callbacks=[lgb.early_stopping(30, verbose=False)])
    return model


def load_split() -> tuple[pd.DataFrame, pd.DataFrame, list[str]]:
    """The same 80% / 20% split every time."""
    features = choose_features()
    data = pd.read_pickle(CLEAN)
    # Leaving out columns can create new duplicates; remove them before splitting so that
    # no test row is a copy of a training row.
    data = data.drop_duplicates([*features, "attack"], ignore_index=True)
    train, test = train_test_split(data, test_size=TEST_SHARE, stratify=data["attack"],
                                   random_state=SEED)
    print(f"{len(data):,} different flows: {len(train):,} for training and validation, "
          f"{len(test):,} for the final test")
    return train.reset_index(drop=True), test.reset_index(drop=True), features


def train_on(part: pd.DataFrame, features: list[str]) -> lgb.LGBMClassifier:
    rows, weights = balance(part["class"])
    return fit(part[features].iloc[rows], part["class"].iloc[rows].astype(str), weights)


def kfold():
    """Train 10 times, each time checking on a different tenth of the training part."""
    train, _, features = load_split()
    folds = StratifiedKFold(FOLDS, shuffle=True, random_state=SEED)
    results = []
    for number, (fit_rows, check_rows) in enumerate(folds.split(train, train["attack"]), 1):
        model = train_on(train.iloc[fit_rows], features)
        check = train.iloc[check_rows]
        truth, guess = check["class"].astype(str).to_numpy(), model.predict(check[features])
        report = classification_report(truth, guess, output_dict=True, zero_division=0)
        normal = truth == "Normal"
        row = {"macro F1": report["macro avg"]["f1-score"],
               "attacks caught": (guess[~normal] != "Normal").mean(),
               "false alarms": (guess[normal] != "Normal").mean()}
        row |= {f"F1 {name}": report[name]["f1-score"] for name in model.classes_}
        results.append(row)
        print(f"fold {number:>2}: macro F1 {row['macro F1']:.3f}, attacks caught "
              f"{row['attacks caught']:.2%}, false alarms {row['false alarms']:.2%}", flush=True)
    table = pd.DataFrame(results)
    table.to_csv(MODELS / "kfold.csv", index=False)
    print("\nOver all folds:")
    print(table.agg(["mean", "std", "min", "max"]).T.round(4).to_string())


def decide(model, chance: np.ndarray, threshold: float) -> np.ndarray:
    """An attack if the model is at least `threshold` sure it is not normal."""
    names = np.array(model.classes_)
    normal = list(names).index("Normal")
    attack_chance = chance.copy()
    attack_chance[:, normal] = -1
    return np.where(1 - chance[:, normal] >= threshold, names[attack_chance.argmax(1)], "Normal")


def alarm_table(model, chance: np.ndarray, truth: np.ndarray) -> pd.DataFrame:
    """For each alarm level: share of attacks caught and false alarms per 1,000 normal flows."""
    normal = truth == "Normal"
    rows = []
    for threshold in [0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 0.95, 0.98, 0.99]:
        flagged = decide(model, chance, threshold) != "Normal"
        caught, alarms = flagged[~normal].mean(), flagged[normal].mean()
        precision = (flagged & ~normal).sum() / max(flagged.sum(), 1)
        rows.append({"alarm level": threshold, "attacks caught": caught,
                     "false alarms per 1,000 normal": alarms * 1000,
                     "alerts that are real": precision,
                     "F1": 2 * precision * caught / max(precision + caught, 1e-9)})
    return pd.DataFrame(rows)


def final():
    train, test, features = load_split()
    # The 80% is split again: 90% to learn from, 10% to choose the alarm level with.
    learn, valid = train_test_split(train, test_size=0.1, stratify=train["attack"],
                                    random_state=SEED)
    model = train_on(learn, features)
    print(f"Trained with {model.best_iteration_} rounds\n")

    levels = alarm_table(model, model.predict_proba(valid[features]),
                         valid["class"].astype(str).to_numpy())
    print("Alarm levels on the validation part:")
    print(levels.round(4).to_string(index=False))
    # Balanced choice: the level with the best F1 (attacks caught vs. real alerts).
    threshold = float(levels.loc[levels["F1"].idxmax(), "alarm level"])
    print(f"\nBalanced alarm level chosen on validation: {threshold}\n")

    chance = model.predict_proba(test[features])
    truth = test["class"].astype(str)
    guess = pd.Series(decide(model, chance, threshold), index=test.index)
    pd.DataFrame(chance, columns=model.classes_).assign(
        truth=truth.to_numpy(), attack=test["attack"].astype(str).to_numpy()
    ).to_pickle(MODELS / "test_scores.pkl")
    print(f"Test on {len(test):,} flows the model never saw (alarm level {threshold}):")
    print(classification_report(truth, guess, digits=3, zero_division=0))
    names = list(model.classes_)
    print("Rows = truth, columns = model's answer")
    print(pd.DataFrame(confusion_matrix(truth, guess, labels=names), names, names).to_string())
    print("\nFound as an attack / named correctly, per original attack:")
    detail = pd.DataFrame({"attack": test["attack"].astype(str), "flows": 1,
                           "flagged": guess != "Normal", "right": guess == truth})
    print(detail.groupby("attack").agg(flows=("flows", "sum"), flagged=("flagged", "mean"),
                                       right=("right", "mean")).round(3).to_string())

    print("\nAlarm levels on the test part (for information; the level was chosen above):")
    print(alarm_table(model, chance, truth.to_numpy()).round(4).to_string(index=False))

    report = classification_report(truth, guess, output_dict=True, zero_division=0)
    MODELS.mkdir(exist_ok=True)
    model.booster_.save_model(str(MODELS / "attack_model.txt"))
    (MODELS / "attack_model.json").write_text(json.dumps({
        "trained": str(date.today()), "dataset": "CSE-CIC-IDS2018",
        "features": features, "classes": names, "threshold": threshold,
        "test": {"flows": len(test), "macro_f1": f1_score(truth, guess, average="macro"),
                 "false_alarm_rate": float((guess[truth == "Normal"] != "Normal").mean()),
                 "per_class": {n: report[n] for n in names}},
    }, indent=2))
    print(f"\nSaved {MODELS / 'attack_model.txt'} and attack_model.json")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("step", choices=["kfold", "final"])
    {"kfold": kfold, "final": final}[parser.parse_args().step]()
