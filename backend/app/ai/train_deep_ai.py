#!/usr/bin/env python3
"""
train_deep_ai.py — Train the DeepMalwareDetector on the EMBER dataset.

EMBER (Endgame Malware BEnchmark for Research) provides 2381-dimensional
feature vectors extracted from ~1.1 M PE files.  This script:

  1. Loads vectorised EMBER features (X_train, y_train, X_test, y_test).
  2. Discards "unlabelled" samples (label == -1).
  3. Fits a StandardScaler on the training set.
  4. Trains a simplified feed-forward head (no byte-sequence / LSTM
     branch since EMBER provides pre-computed features, not raw bytes).
  5. Saves model weights + scaler so DeepMalwareDetector can load them
     at startup via ``load_weights()``.

Prerequisites
─────────────
  pip install ember numpy scikit-learn tensorflow

Usage
─────
  # Download & vectorise EMBER first (one-time):
  ember_download 2018 --directory /data/ember

  # Then train:
  python -m app.ai.train_deep_ai \\
      --ember-dir /data/ember/ember2018 \\
      --output-dir app/ai/ai_models \\
      --epochs 30 --batch-size 256
"""

from __future__ import annotations

import argparse
import logging
import pickle
import sys
from pathlib import Path
from typing import Tuple

import numpy as np

logger = logging.getLogger(__name__)


# ── Data loading ─────────────────────────────────────────────────────────────

def load_ember(ember_dir: Path) -> Tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
    """Load vectorised EMBER features using the ``ember`` package.

    Returns (X_train, y_train, X_test, y_test).
    Samples with label == -1 (unlabelled) are dropped.
    """
    try:
        import ember
    except ImportError:
        logger.error(
            "The 'ember' package is required.  Install it with:\n"
            "  pip install git+https://github.com/elastic/ember.git"
        )
        sys.exit(1)

    logger.info("Loading EMBER data from %s …", ember_dir)
    X_train, y_train, X_test, y_test = ember.read_vectorized_features(str(ember_dir))

    # Drop unlabelled (-1)
    train_mask = y_train != -1
    test_mask = y_test != -1
    X_train, y_train = X_train[train_mask], y_train[train_mask]
    X_test, y_test = X_test[test_mask], y_test[test_mask]

    logger.info(
        "Loaded %d train / %d test samples  (feature dim = %d)",
        len(y_train), len(y_test), X_train.shape[1],
    )
    return X_train, y_train, X_test, y_test


# ── Model builder ────────────────────────────────────────────────────────────

def build_ember_model(feature_dim: int = 2381):
    """Build a feed-forward classifier that mirrors the *statistical-features*
    branch of the full DeepMalwareDetector but is sized for EMBER vectors.

    The dense head can later be distilled or grafted onto the main
    CNN+LSTM architecture.
    """
    import tensorflow as tf
    from tensorflow import keras
    from tensorflow.keras import layers

    inp = keras.Input(shape=(feature_dim,), name="ember_features")
    x = layers.Dense(512, activation="relu", name="dense_1")(inp)
    x = layers.BatchNormalization()(x)
    x = layers.Dropout(0.3)(x)
    x = layers.Dense(256, activation="relu", name="dense_2")(x)
    x = layers.BatchNormalization()(x)
    x = layers.Dropout(0.3)(x)
    x = layers.Dense(128, activation="relu", name="dense_3")(x)
    x = layers.BatchNormalization()(x)
    x = layers.Dropout(0.2)(x)
    x = layers.Dense(64, activation="relu", name="dense_4")(x)
    out = layers.Dense(1, activation="sigmoid", name="malware_probability")(x)

    model = keras.Model(inputs=inp, outputs=out, name="EmberMalwareDetector")
    model.compile(
        optimizer=keras.optimizers.Adam(learning_rate=1e-3),
        loss="binary_crossentropy",
        metrics=["accuracy", "AUC"],
    )
    model.summary(print_fn=logger.info)
    return model


# ── Training loop ────────────────────────────────────────────────────────────

def train(
    ember_dir: Path,
    output_dir: Path,
    epochs: int = 30,
    batch_size: int = 256,
) -> None:
    from sklearn.preprocessing import StandardScaler
    import tensorflow as tf
    from tensorflow.keras import callbacks as cb

    X_train, y_train, X_test, y_test = load_ember(ember_dir)

    # Scale features
    scaler = StandardScaler()
    X_train = scaler.fit_transform(X_train)
    X_test = scaler.transform(X_test)

    feature_dim = X_train.shape[1]
    model = build_ember_model(feature_dim)

    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    weights_path = output_dir / "ember_weights.h5"
    scaler_path = output_dir / "feature_scaler.pkl"

    callbacks_list = [
        cb.EarlyStopping(monitor="val_loss", patience=5, restore_best_weights=True),
        cb.ModelCheckpoint(str(weights_path), monitor="val_loss", save_weights_only=True, save_best_only=True),
        cb.ReduceLROnPlateau(monitor="val_loss", factor=0.5, patience=3, min_lr=1e-6),
    ]

    logger.info("Starting training — %d epochs, batch=%d", epochs, batch_size)
    history = model.fit(
        X_train, y_train,
        validation_data=(X_test, y_test),
        epochs=epochs,
        batch_size=batch_size,
        callbacks=callbacks_list,
        verbose=1,
    )

    # Evaluate
    loss, acc, auc = model.evaluate(X_test, y_test, verbose=0)
    logger.info("Test loss=%.4f  acc=%.4f  AUC=%.4f", loss, acc, auc)

    # Save final weights + scaler
    model.save_weights(str(weights_path))
    with open(scaler_path, "wb") as f:
        pickle.dump(scaler, f)

    logger.info("Weights saved to %s", weights_path)
    logger.info("Scaler saved to  %s", scaler_path)
    logger.info(
        "To use in production:\n"
        "  from app.ai.deep_ai_model import DeepMalwareDetector\n"
        "  detector = DeepMalwareDetector(weights_path=Path('%s'))",
        weights_path,
    )


# ── CLI ──────────────────────────────────────────────────────────────────────

def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s  %(message)s")

    parser = argparse.ArgumentParser(description="Train DeepMalwareDetector on EMBER")
    parser.add_argument("--ember-dir", type=Path, required=True, help="Path to vectorised EMBER dataset directory")
    parser.add_argument("--output-dir", type=Path, default=Path(__file__).parent / "ai_models", help="Directory to save weights + scaler")
    parser.add_argument("--epochs", type=int, default=30)
    parser.add_argument("--batch-size", type=int, default=256)
    args = parser.parse_args()

    train(args.ember_dir, args.output_dir, args.epochs, args.batch_size)


if __name__ == "__main__":
    main()
