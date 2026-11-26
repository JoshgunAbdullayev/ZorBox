# AI Model - İstifadə Təlimatı

## AI Model Xüsusiyyətləri

Bu sistem deep learning AI modelindən istifadə edir malware detection üçün.

### Əsas Xüsusiyyətlər

1. **Neural Network**
   - CNN (Convolutional Neural Network) qatları
   - LSTM (Long Short-Term Memory) qatları
   - Multi-branch architecture

2. **Deep Learning**
   - TensorFlow/Keras əsaslı
   - Batch Normalization
   - Dropout regularization
   - Adam optimizer

3. **Transfer Learning**
   - Embedding layer transfer learning üçün hazırdır
   - Pre-trained model yükləmə dəstəyi var

4. **Böyük Veri Seti Dəstəyi**
   - Training pipeline
   - Validation split
   - Model checkpointing

5. **Ensemble Model**
   - Deep Learning + Traditional methods
   - Ağırlıqlı kombinasiya

## Quraşdırma

### 1. Lazımi Paketləri Yükləyin

```bash
pip install tensorflow keras scikit-learn numpy pandas
```

və ya

```bash
pip install -r requirements_ai.txt
```

### 2. Model İstifadəsi

Model avtomatik yüklənir. Əgər model yoxdursa, ilk istifadədə sintetik veri ilə təlim edilir.

### 3. Model Təlimi (İstəyə görə)

Real veri ilə təlim etmək üçün:

```bash
python train_ai_model.py
```

## Model Arxitekturası

```
Input (Byte Sequence) → Embedding → CNN Layers → MaxPooling
                                                      ↓
Input (Statistical Features) → Dense Layers ───→ Concatenate
                                                      ↓
Input (Byte Sequence) → Embedding → LSTM Layers ────→ Combined Features
                                                      ↓
                                              Dense Layers (256→128→64)
                                                      ↓
                                              Output (Malware Probability)
```

## Model Parametrləri

- **Input 1**: Byte sequence (1000 bytes)
- **Input 2**: Statistical features (20 features)
- **CNN Filters**: 64, 128
- **LSTM Units**: 128, 64
- **Embedding Dimension**: 128
- **Dropout Rate**: 0.3
- **Activation**: Sigmoid (binary classification)

## İş Axını

1. **Deep Learning AI** (Əsas)
   - CNN + LSTM neural network
   - Byte-level və feature-level analiz
   - Ən yüksək prioritet

2. **Ensemble AI** (İkinci)
   - Deep Learning + Traditional methods
   - Ağırlıqlı kombinasiya (70% DL, 30% Traditional)

3. **Zorbox AI** (Yedək)
   - Rule-based sistem
   - Deep Learning yoxdursa istifadə olunur

## Model Faylları

- `ai_models/deep_malware_model.h5` - Təlim edilmiş model
- `ai_models/feature_scaler.pkl` - Feature normalizer
- `ai_models/model_config.json` - Model konfiqurasiyası

## Performans

- **Təlim**: GPU tövsiyə olunur (CPU-da da işləyir)
- **Təxmin**: Sürətli (adətən <1 saniyə)
- **Yaddaş**: ~100-200 MB model ölçüsü

## Qeydlər

- İlk istifadədə model sintetik veri ilə təlim edilir
- Daha yaxşı nəticələr üçün real malware/clean veri seti ilə təlim edin
- TensorFlow yüklü deyilsə, sistem avtomatik traditional method-a keçir

## Təkmilləşdirmə Tövsiyələri

1. **Daha Böyük Veri Seti**: Minlərlə nümunə ilə təlim edin
2. **Transfer Learning**: Pre-trained embeddings istifadə edin
3. **Hyperparameter Tuning**: Learning rate, batch size optimallaşdırın
4. **Data Augmentation**: Daha çox training data yaradın

## Problemlər və Həllər

Əgər model yüklənmirsə:
- TensorFlow quraşdırıldığını yoxlayın
- `ai_models` qovluğunun mövcud olduğunu yoxlayın
- Log fayllarına baxın

Əgər təxmin yavaşdırsa:
- GPU istifadə edin
- Model ölçüsünü azaldın
- Batch size-i artırın
