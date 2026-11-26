"""
Deep Learning AI Model for Malware Detection
Professional-grade neural network-based malware detection system
Uses CNN, LSTM, and Transfer Learning for advanced threat detection
"""
import os
import logging
import pickle
import json
from typing import Dict, Any, List, Optional, Tuple
from pathlib import Path
import warnings
warnings.filterwarnings('ignore')

logger = logging.getLogger(__name__)

# Deep Learning Libraries
try:
    import numpy as np
    NUMPY_AVAILABLE = True
except ImportError:
    NUMPY_AVAILABLE = False
    logger.error("NumPy not available. Install with: pip install numpy")
    raise

try:
    import tensorflow as tf
    from tensorflow import keras
    from tensorflow.keras import layers, models, optimizers, callbacks
    from tensorflow.keras.preprocessing.sequence import pad_sequences
    TENSORFLOW_AVAILABLE = True
    logger.info("TensorFlow version: %s", tf.__version__)
except ImportError:
    TENSORFLOW_AVAILABLE = False
    logger.error("TensorFlow not available. Install with: pip install tensorflow")
    raise

try:
    from sklearn.model_selection import train_test_split
    from sklearn.preprocessing import StandardScaler, LabelEncoder
    SKLEARN_AVAILABLE = True
except ImportError:
    SKLEARN_AVAILABLE = False
    StandardScaler = None
    logger.warning("scikit-learn not available. Some features may be limited.")

# Model configuration
MODEL_DIR = Path(__file__).parent / "ai_models"
MODEL_DIR.mkdir(exist_ok=True)
MODEL_PATH = MODEL_DIR / "deep_malware_model.h5"
SCALER_PATH = MODEL_DIR / "feature_scaler.pkl"
ENCODER_PATH = MODEL_DIR / "label_encoder.pkl"
CONFIG_PATH = MODEL_DIR / "model_config.json"

# Model hyperparameters
MAX_SEQUENCE_LENGTH = 1000  # For byte sequences
EMBEDDING_DIM = 128
LSTM_UNITS = 128
CNN_FILTERS = 64
DROPOUT_RATE = 0.3
BATCH_SIZE = 32
EPOCHS = 50
LEARNING_RATE = 0.001


class DeepMalwareDetector:
    """
    Deep Learning-based Malware Detection System
    Uses CNN + LSTM architecture with transfer learning
    """
    
    def __init__(self, model_path: Optional[Path] = None, weights_path: Optional[Path] = None):
        """Initialize the Deep Learning model.

        Args:
            model_path: Full saved-model path (.h5 / SavedModel dir).
                        Falls back to ``MODEL_PATH``.
            weights_path: Optional path to a standalone weights file
                          (.h5 / .weights.h5).  When supplied, the model
                          architecture is created first and then the
                          pre-trained weights are loaded on top.  This is
                          the recommended flow for deploying EMBER-trained
                          weights.
        """
        self.model = None
        self.scaler = None
        self.label_encoder = None
        self.is_trained = False
        self.model_path = model_path or MODEL_PATH
        self._weights_path = weights_path
        
        # Try to load existing full model first
        if self.model_path.exists():
            try:
                self.load_model()
                logger.info("Deep Learning model loaded successfully")
            except Exception as e:
                logger.warning(f"Failed to load existing model: {e}. Will create new model.")
                self._create_model()
        else:
            logger.info("No existing model found. Creating new model...")
            self._create_model()

        # If a separate weights file was provided, load it on top of the
        # freshly-created (or loaded) architecture.
        if self._weights_path and Path(self._weights_path).exists():
            self.load_weights(self._weights_path)
    
    # ── Weight loading ───────────────────────────────────────────────────

    def load_weights(self, path: Path) -> None:
        """Load pre-trained weights into the current model architecture.

        Supports:
          * Keras HDF5 weights (``*.h5``, ``*.weights.h5``)
          * Keras native format directory

        After loading, ``self.is_trained`` is set to **True** so the
        prediction pipeline knows the model is usable.

        Also loads the companion ``feature_scaler.pkl`` if it sits next
        to the weights file.
        """
        path = Path(path)
        if not path.exists():
            raise FileNotFoundError(f"Weights file not found: {path}")

        if self.model is None:
            self._create_model()

        self.model.load_weights(str(path))
        self.is_trained = True
        logger.info("Pre-trained weights loaded from %s", path)

        # Try loading a companion scaler from the same directory
        companion_scaler = path.parent / "feature_scaler.pkl"
        if companion_scaler.exists():
            with open(companion_scaler, 'rb') as f:
                self.scaler = pickle.load(f)
            logger.info("Companion feature scaler loaded from %s", companion_scaler)
    
    def _create_model(self):
        """Create a new deep learning model architecture"""
        logger.info("🔨 Creating deep learning model architecture...")
        
        # Input for byte sequences (CNN + LSTM branch)
        byte_input = keras.Input(shape=(MAX_SEQUENCE_LENGTH,), name='byte_sequence')
        
        # Embedding layer (transfer learning ready)
        embedding = layers.Embedding(
            input_dim=256,  # Byte values 0-255
            output_dim=EMBEDDING_DIM,
            input_length=MAX_SEQUENCE_LENGTH,
            name='byte_embedding'
        )(byte_input)
        
        # CNN layers for pattern detection
        conv1 = layers.Conv1D(
            filters=CNN_FILTERS,
            kernel_size=3,
            activation='relu',
            padding='same',
            name='conv1d_1'
        )(embedding)
        conv1 = layers.BatchNormalization()(conv1)
        conv1 = layers.Dropout(DROPOUT_RATE)(conv1)
        
        conv2 = layers.Conv1D(
            filters=CNN_FILTERS * 2,
            kernel_size=5,
            activation='relu',
            padding='same',
            name='conv1d_2'
        )(conv1)
        conv2 = layers.BatchNormalization()(conv2)
        conv2 = layers.Dropout(DROPOUT_RATE)(conv2)
        
        # Max pooling
        pooled = layers.GlobalMaxPooling1D()(conv2)
        
        # LSTM branch for sequential patterns
        lstm_out = layers.LSTM(
            LSTM_UNITS,
            return_sequences=True,
            dropout=DROPOUT_RATE,
            name='lstm_1'
        )(embedding)
        lstm_out = layers.LSTM(
            LSTM_UNITS // 2,
            dropout=DROPOUT_RATE,
            name='lstm_2'
        )(lstm_out)
        
        # Feature input (statistical features)
        feature_input = keras.Input(shape=(20,), name='statistical_features')
        feature_dense = layers.Dense(64, activation='relu', name='feature_dense_1')(feature_input)
        feature_dense = layers.BatchNormalization()(feature_dense)
        feature_dense = layers.Dropout(DROPOUT_RATE)(feature_dense)
        feature_dense = layers.Dense(32, activation='relu', name='feature_dense_2')(feature_dense)
        
        # Concatenate all branches
        combined = layers.concatenate([pooled, lstm_out, feature_dense], name='combined_features')
        
        # Dense layers
        dense1 = layers.Dense(256, activation='relu', name='dense_1')(combined)
        dense1 = layers.BatchNormalization()(dense1)
        dense1 = layers.Dropout(DROPOUT_RATE)(dense1)
        
        dense2 = layers.Dense(128, activation='relu', name='dense_2')(dense1)
        dense2 = layers.BatchNormalization()(dense2)
        dense2 = layers.Dropout(DROPOUT_RATE)(dense2)
        
        dense3 = layers.Dense(64, activation='relu', name='dense_3')(dense2)
        
        # Output layer (binary classification: malware or clean)
        output = layers.Dense(1, activation='sigmoid', name='malware_probability')(dense3)
        
        # Create model
        self.model = models.Model(
            inputs=[byte_input, feature_input],
            outputs=output,
            name='DeepMalwareDetector'
        )
        
        # Compile model
        self.model.compile(
            optimizer=optimizers.Adam(learning_rate=LEARNING_RATE),
            loss='binary_crossentropy',
            metrics=['accuracy', 'precision', 'recall']
        )
        
        logger.info("✅ Deep learning model created successfully")
        logger.info(f"📊 Model parameters: {self.model.count_params():,}")
    
    def extract_byte_sequence(self, file_path: str, max_length: int = MAX_SEQUENCE_LENGTH) -> np.ndarray:
        """Extract byte sequence from file"""
        try:
            with open(file_path, 'rb') as f:
                bytes_data = f.read(max_length * 2)  # Read more, then sample
                if len(bytes_data) < max_length:
                    # Pad with zeros if file is too short
                    bytes_data = bytes_data + b'\x00' * (max_length - len(bytes_data))
                else:
                    # Sample evenly if file is too long
                    indices = np.linspace(0, len(bytes_data) - 1, max_length, dtype=int)
                    sampled_bytes = bytes([bytes_data[i] for i in indices])
                    bytes_data = sampled_bytes
                
                # Convert to numpy array
                byte_array = np.frombuffer(bytes_data[:max_length], dtype=np.uint8)
                return byte_array.astype(np.int32)
        except Exception as e:
            logger.error(f"Error extracting byte sequence: {e}")
            return np.zeros(max_length, dtype=np.int32)
    
    def extract_statistical_features(self, file_path: str) -> np.ndarray:
        """Extract statistical features from file"""
        features = np.zeros(20, dtype=np.float32)
        
        try:
            with open(file_path, 'rb') as f:
                data = f.read(1024 * 1024)  # Read first 1MB
            
            if len(data) == 0:
                return features
            
            # Convert to numpy array
            byte_array = np.frombuffer(data, dtype=np.uint8)
            
            # Statistical features
            features[0] = len(data) / (1024 * 1024)  # File size in MB (normalized)
            features[1] = np.mean(byte_array) / 255.0  # Mean byte value
            features[2] = np.std(byte_array) / 255.0  # Standard deviation
            features[3] = np.median(byte_array) / 255.0  # Median
            features[4] = self._calculate_entropy(byte_array)  # Entropy
            features[5] = np.min(byte_array) / 255.0  # Min
            features[6] = np.max(byte_array) / 255.0  # Max
            features[7] = np.percentile(byte_array, 25) / 255.0  # Q1
            features[8] = np.percentile(byte_array, 75) / 255.0  # Q3
            
            # Pattern features
            features[9] = np.sum(byte_array == 0) / len(byte_array) if len(byte_array) > 0 else 0  # Null bytes ratio
            features[10] = np.sum(byte_array > 127) / len(byte_array) if len(byte_array) > 0 else 0  # High bytes ratio
            
            # String features (ASCII printable)
            ascii_count = np.sum((byte_array >= 32) & (byte_array <= 126))
            features[11] = ascii_count / len(byte_array) if len(byte_array) > 0 else 0
            
            # Repetition features
            unique_bytes = len(np.unique(byte_array))
            features[12] = unique_bytes / 256.0  # Unique byte ratio
            
            # Additional statistical features
            features[13] = np.sum(byte_array % 2) / len(byte_array) if len(byte_array) > 0 else 0  # Even/odd ratio
            features[14] = np.sum(byte_array < 16) / len(byte_array) if len(byte_array) > 0 else 0  # Low bytes
            features[15] = np.sum(byte_array > 240) / len(byte_array) if len(byte_array) > 0 else 0  # High bytes
            
            # Entropy of different chunks
            chunk_size = len(byte_array) // 4
            if chunk_size > 0:
                chunks = [byte_array[i:i+chunk_size] for i in range(0, len(byte_array), chunk_size)][:4]
                entropies = [self._calculate_entropy(chunk) for chunk in chunks]
                features[16] = np.mean(entropies) if entropies else 0
                features[17] = np.std(entropies) if len(entropies) > 1 else 0
            else:
                features[16] = features[4]
                features[17] = 0
            
            # File extension features (simple encoding)
            ext = Path(file_path).suffix.lower()
            ext_hash = hash(ext) % 1000 / 1000.0
            features[18] = ext_hash
            
            # File size category
            size_cat = min(len(data) / (10 * 1024 * 1024), 1.0)  # Normalize to 10MB
            features[19] = size_cat
            
        except Exception as e:
            logger.error(f"Error extracting statistical features: {e}")
        
        return features
    
    def _calculate_entropy(self, data: np.ndarray) -> float:
        """Calculate Shannon entropy"""
        if len(data) == 0:
            return 0.0
        
        value_counts = np.bincount(data)
        value_counts = value_counts[value_counts > 0]
        probabilities = value_counts / len(data)
        entropy = -np.sum(probabilities * np.log2(probabilities))
        return entropy / 8.0  # Normalize to 0-1 range
    
    def prepare_features(self, file_path: str) -> Tuple[np.ndarray, np.ndarray]:
        """Prepare features for model prediction"""
        byte_seq = self.extract_byte_sequence(file_path)
        stat_features = self.extract_statistical_features(file_path)
        
        # Reshape for model input
        byte_seq = byte_seq.reshape(1, -1)
        stat_features = stat_features.reshape(1, -1)
        
        return byte_seq, stat_features
    
    def predict(self, file_path: str) -> Dict[str, Any]:
        """Predict if file is malware"""
        try:
            if not self.model:
                return {
                    "status": "error",
                    "error": "Model not initialized",
                    "confidence": 0.0
                }
            
            # Prepare features
            byte_seq, stat_features = self.prepare_features(file_path)
            
            # Make prediction
            prediction = self.model.predict(
                [byte_seq, stat_features],
                verbose=0,
                batch_size=1
            )[0][0]
            
            # Determine risk level
            if prediction >= 0.7:
                risk_level = "BIG"
            elif prediction >= 0.4:
                risk_level = "MEDIUM"
            else:
                risk_level = "LOW"
            
            return {
                "status": "completed",
                "is_malware": prediction >= 0.5,
                "confidence": float(prediction),
                "risk_level": risk_level,
                "model_type": "Deep Learning (CNN+LSTM)",
                "prediction_breakdown": {
                    "malware_probability": float(prediction),
                    "clean_probability": float(1 - prediction)
                }
            }
        except Exception as e:
            logger.error(f"Deep learning prediction error: {e}")
            return {
                "status": "error",
                "error": str(e),
                "confidence": 0.0
            }
    
    def train(self, training_data: List[Tuple[str, int]], validation_split: float = 0.2):
        """
        Train the model on provided data
        training_data: List of (file_path, label) tuples where label is 0 (clean) or 1 (malware)
        """
        if not training_data:
            logger.warning("No training data provided. Using synthetic data for initial training.")
            training_data = self._generate_synthetic_data()
        
        logger.info(f"📚 Training model on {len(training_data)} samples...")
        
        # Prepare data
        X_byte = []
        X_features = []
        y = []
        
        for file_path, label in training_data:
            try:
                byte_seq, stat_features = self.prepare_features(file_path)
                X_byte.append(byte_seq[0])
                X_features.append(stat_features[0])
                y.append(label)
            except Exception as e:
                logger.warning(f"Skipping file {file_path}: {e}")
                continue
        
        if len(X_byte) == 0:
            logger.error("No valid training samples found!")
            return
        
        X_byte = np.array(X_byte)
        X_features = np.array(X_features)
        y = np.array(y)
        
        # Split data
        if SKLEARN_AVAILABLE:
            X_byte_train, X_byte_val, X_feat_train, X_feat_val, y_train, y_val = train_test_split(
                X_byte, X_features, y, test_size=validation_split, random_state=42, stratify=y
            )
        else:
            split_idx = int(len(X_byte) * (1 - validation_split))
            X_byte_train, X_byte_val = X_byte[:split_idx], X_byte[split_idx:]
            X_feat_train, X_feat_val = X_features[:split_idx], X_features[split_idx:]
            y_train, y_val = y[:split_idx], y[split_idx:]
        
        # Normalize features
        if SKLEARN_AVAILABLE and StandardScaler is not None:
            if self.scaler is None:
                self.scaler = StandardScaler()
                X_feat_train = self.scaler.fit_transform(X_feat_train)
                X_feat_val = self.scaler.transform(X_feat_val)
            else:
                X_feat_train = self.scaler.transform(X_feat_train)
                X_feat_val = self.scaler.transform(X_feat_val)
        
        # Callbacks
        callbacks_list = [
            callbacks.EarlyStopping(
                monitor='val_loss',
                patience=10,
                restore_best_weights=True
            ),
            callbacks.ModelCheckpoint(
                str(self.model_path),
                monitor='val_loss',
                save_best_only=True,
                verbose=1
            ),
            callbacks.ReduceLROnPlateau(
                monitor='val_loss',
                factor=0.5,
                patience=5,
                min_lr=1e-7
            )
        ]
        
        # Train model
        history = self.model.fit(
            [X_byte_train, X_feat_train],
            y_train,
            validation_data=([X_byte_val, X_feat_val], y_val),
            batch_size=BATCH_SIZE,
            epochs=EPOCHS,
            callbacks=callbacks_list,
            verbose=1
        )
        
        self.is_trained = True
        logger.info("✅ Model training completed")
        
        # Save model and scaler
        self.save_model()
        
        return history
    
    def _generate_synthetic_data(self) -> List[Tuple[str, int]]:
        """Generate synthetic training data for initial model"""
        logger.info("🔧 Generating synthetic training data...")
        synthetic_data = []
        
        # Create temporary directory for synthetic files
        temp_dir = Path(__file__).parent / "temp_training"
        temp_dir.mkdir(exist_ok=True)
        
        # Generate synthetic malware-like files (high entropy, suspicious patterns)
        for i in range(50):
            file_path = temp_dir / f"synthetic_malware_{i}.bin"
            # Generate high entropy data (malware-like)
            data = np.random.bytes(1024)
            with open(file_path, 'wb') as f:
                f.write(data)
            synthetic_data.append((str(file_path), 1))
        
        # Generate synthetic clean files (lower entropy, more structured)
        for i in range(50):
            file_path = temp_dir / f"synthetic_clean_{i}.bin"
            # Generate more structured data (clean-like)
            data = b'Hello World ' * 100 + b'\x00' * 200
            with open(file_path, 'wb') as f:
                f.write(data)
            synthetic_data.append((str(file_path), 0))
        
        logger.info(f"✅ Generated {len(synthetic_data)} synthetic samples")
        return synthetic_data
    
    def save_model(self):
        """Save model and associated files"""
        try:
            # Save model
            self.model.save(str(self.model_path))
            logger.info(f"💾 Model saved to {self.model_path}")
            
            # Save scaler
            if self.scaler:
                with open(SCALER_PATH, 'wb') as f:
                    pickle.dump(self.scaler, f)
                logger.info(f"💾 Scaler saved to {SCALER_PATH}")
            
            # Save config
            config = {
                "max_sequence_length": MAX_SEQUENCE_LENGTH,
                "embedding_dim": EMBEDDING_DIM,
                "lstm_units": LSTM_UNITS,
                "cnn_filters": CNN_FILTERS,
                "dropout_rate": DROPOUT_RATE,
                "is_trained": self.is_trained
            }
            with open(CONFIG_PATH, 'w') as f:
                json.dump(config, f, indent=2)
            logger.info(f"💾 Config saved to {CONFIG_PATH}")
        except Exception as e:
            logger.error(f"Error saving model: {e}")
    
    def load_model(self):
        """Load model and associated files"""
        try:
            # Load model
            self.model = keras.models.load_model(str(self.model_path))
            logger.info(f"📂 Model loaded from {self.model_path}")
            
            # Load scaler
            if SCALER_PATH.exists():
                with open(SCALER_PATH, 'rb') as f:
                    self.scaler = pickle.load(f)
                logger.info(f"📂 Scaler loaded from {SCALER_PATH}")
            
            # Load config
            if CONFIG_PATH.exists():
                with open(CONFIG_PATH, 'r') as f:
                    config = json.load(f)
                self.is_trained = config.get("is_trained", False)
                logger.info(f"📂 Config loaded from {CONFIG_PATH}")
        except Exception as e:
            logger.error(f"Error loading model: {e}")
            raise


class DeepLearningEnsemble:
    """
    Ensemble model combining deep learning with traditional methods
    """
    
    def __init__(self):
        """Initialize ensemble model"""
        self.deep_model = None
        self.ensemble_weights = {
            "deep_learning": 0.7,  # Deep learning gets 70% weight
            "traditional": 0.3     # Traditional methods get 30% weight
        }
        
        try:
            self.deep_model = DeepMalwareDetector()
            logger.info("✅ Deep Learning Ensemble initialized")
        except Exception as e:
            logger.warning(f"⚠️ Deep Learning model not available: {e}")
    
    def analyze_file(self, file_path: str, traditional_score: float = 0.0) -> Dict[str, Any]:
        """Analyze file using ensemble approach"""
        results = {
            "status": "completed",
            "deep_learning": None,
            "traditional": traditional_score,
            "ensemble": None
        }
        
        # Deep learning prediction
        if self.deep_model:
            try:
                dl_result = self.deep_model.predict(file_path)
                results["deep_learning"] = dl_result.get("confidence", 0.0)
            except Exception as e:
                logger.warning(f"Deep learning prediction failed: {e}")
                results["deep_learning"] = 0.0
        
        # Ensemble score
        dl_score = results["deep_learning"] or 0.0
        trad_score = results["traditional"] or 0.0
        
        ensemble_score = (
            dl_score * self.ensemble_weights["deep_learning"] +
            trad_score * self.ensemble_weights["traditional"]
        )
        
        results["ensemble"] = ensemble_score
        results["is_malware"] = ensemble_score >= 0.5
        results["confidence"] = ensemble_score
        
        # Risk level
        if ensemble_score >= 0.7:
            results["risk_level"] = "BIG"
        elif ensemble_score >= 0.4:
            results["risk_level"] = "MEDIUM"
        else:
            results["risk_level"] = "LOW"
        
        return results

