"""
Training Script for Deep Learning Malware Detection Model
This script trains the neural network model on malware and clean files
"""
import os
import sys
import logging
from pathlib import Path
from typing import List, Tuple

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s | %(levelname)-8s | %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S'
)
logger = logging.getLogger(__name__)

try:
    from deep_ai_model import DeepMalwareDetector
except ImportError as e:
    logger.error(f"Failed to import DeepMalwareDetector: {e}")
    logger.error("Make sure deep_ai_model.py is in the same directory")
    sys.exit(1)


def collect_training_files(malware_dir: str, clean_dir: str) -> List[Tuple[str, int]]:
    """
    Collect training files from directories
    Returns list of (file_path, label) tuples
    label: 0 = clean, 1 = malware
    """
    training_data = []
    
    # Collect malware files
    malware_path = Path(malware_dir)
    if malware_path.exists():
        malware_files = list(malware_path.glob("**/*"))
        malware_files = [f for f in malware_files if f.is_file()]
        for file_path in malware_files:
            training_data.append((str(file_path), 1))
        logger.info(f"📁 Found {len(malware_files)} malware files")
    else:
        logger.warning(f"⚠️ Malware directory not found: {malware_dir}")
    
    # Collect clean files
    clean_path = Path(clean_dir)
    if clean_path.exists():
        clean_files = list(clean_path.glob("**/*"))
        clean_files = [f for f in clean_files if f.is_file()]
        for file_path in clean_files:
            training_data.append((str(file_path), 0))
        logger.info(f"📁 Found {len(clean_files)} clean files")
    else:
        logger.warning(f"⚠️ Clean directory not found: {clean_dir}")
    
    return training_data


def main():
    """Main training function"""
    logger.info("=" * 80)
    logger.info("🧠 Deep Learning Malware Detection Model Training")
    logger.info("=" * 80)
    
    # Initialize model
    logger.info("📦 Initializing Deep Learning model...")
    model = DeepMalwareDetector()
    
    # Collect training data
    # You can modify these paths to point to your malware and clean file directories
    malware_dir = input("Enter path to malware files directory (or press Enter for synthetic data): ").strip()
    clean_dir = input("Enter path to clean files directory (or press Enter for synthetic data): ").strip()
    
    if malware_dir and clean_dir:
        training_data = collect_training_files(malware_dir, clean_dir)
        if not training_data:
            logger.warning("⚠️ No training files found. Using synthetic data.")
            training_data = None
    else:
        logger.info("📝 Using synthetic training data...")
        training_data = None
    
    # Train model
    logger.info("🚀 Starting model training...")
    try:
        history = model.train(training_data, validation_split=0.2)
        logger.info("✅ Model training completed successfully!")
        logger.info(f"💾 Model saved to: {model.model_path}")
    except Exception as e:
        logger.error(f"❌ Training failed: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()

