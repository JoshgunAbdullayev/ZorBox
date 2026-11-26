"""
Legacy heuristic risk scoring engine (superseded by ai_scorer.py / HeuristicScorer)
"""
import logging
from typing import Dict, Any, List

logger = logging.getLogger(__name__)


class HeuristicScorer:
    """Legacy heuristic risk scoring (sklearn-based)."""
    
    def __init__(self):
        self.model = None
        self._initialize_model()
    
    def _initialize_model(self):
        """Initializes AI model"""
        try:
            from sklearn.linear_model import LogisticRegression
            import numpy as np
            self.model = LogisticRegression(random_state=42, max_iter=1000)
            X_train = np.array([
                [0, 0, 5.0, 0, 0, 0],
                [1, 1, 6.0, 0, 0, 0],
                [2, 2, 6.5, 1, 1, 0],
                [3, 4, 7.0, 1, 2, 1],
                [5, 6, 7.5, 2, 3, 2],
                [7, 10, 8.0, 3, 4, 3],
                [10, 12, 8.2, 4, 5, 4],
                [15, 20, 8.5, 5, 8, 5],
                [20, 25, 8.8, 8, 10, 6]
            ])
            y_train = np.array([0, 0, 1, 1, 2, 2, 2, 3, 3])
            self.model.fit(X_train, y_train)
        except ImportError:
            logger.warning("scikit-learn not installed. AI scoring will use rule-based fallback.")
            self.model = None
        except Exception as e:
            logger.warning(f"Failed to initialize AI model: {str(e)}")
            self.model = None
    
    def extract_features(self, analysis_result: Dict[str, Any]) -> List[float]:
        """Extracts features"""
        features = []
        yara_matches = 0
        if "static_analysis" in analysis_result and "yara_scan" in analysis_result["static_analysis"]:
            yara_matches = analysis_result["static_analysis"]["yara_scan"].get("total_matches", 0)
        features.append(float(yara_matches))
        
        suspicious_count = len(analysis_result.get("threats", []))
        features.append(float(suspicious_count))
        
        entropy_score = 5.0
        if "static_analysis" in analysis_result and "pe_analysis" in analysis_result["static_analysis"]:
            pe_info = analysis_result["static_analysis"]["pe_analysis"].get("pe_info", {})
            sections = pe_info.get("sections", [])
            if sections:
                entropies = [s.get("entropy", 5.0) for s in sections]
                entropy_score = max(entropies) if entropies else 5.0
        features.append(entropy_score)
        
        encoded_count = 0
        if "static_analysis" in analysis_result and "script_analysis" in analysis_result["static_analysis"]:
            encoded_count = len(analysis_result["static_analysis"]["script_analysis"].get("encoded_payloads", []))
        features.append(float(encoded_count))
        
        obfuscation_count = 0
        if "static_analysis" in analysis_result and "script_analysis" in analysis_result["static_analysis"]:
            obfuscation_count = len(analysis_result["static_analysis"]["script_analysis"].get("obfuscation_techniques", []))
        features.append(float(obfuscation_count))
        
        network_count = 0
        if "static_analysis" in analysis_result and "script_analysis" in analysis_result["static_analysis"]:
            network_count = len(analysis_result["static_analysis"]["script_analysis"].get("network_indicators", []))
        features.append(float(network_count))
        
        return features
    
    def calculate_score(self, analysis_result: Dict[str, Any]) -> Dict[str, Any]:
        """Calculates heuristic risk score"""
        result = {
            "heuristic_score": 0,
            "heuristic_risk_level": "Unknown",
            "confidence": 0.0,
            "features": {},
            "explanation": []
        }
        
        if not self.model:
            threats = analysis_result.get("threats", [])
            score = len(threats) * 10
            result["heuristic_score"] = min(score, 100)
            result["heuristic_risk_level"] = "High" if score > 50 else "Medium" if score > 20 else "Low"
            return result
        
        try:
            import numpy as np
            features = self.extract_features(analysis_result)
            feature_names = ["yara_matches", "suspicious_count", "entropy_score",
                           "encoded_payloads", "obfuscation_count", "network_indicators"]
            result["features"] = dict(zip(feature_names, features))
            
            X = np.array([features])
            prediction = self.model.predict(X)[0]
            probabilities = self.model.predict_proba(X)[0]
            risk_levels = ["Low", "Medium", "High", "Critical"]
            predicted_level = risk_levels[prediction] if prediction < len(risk_levels) else "Unknown"
            
            base_score = prediction * 25
            threats_count = len(analysis_result.get("threats", []))
            threats_bonus = min(threats_count * 3, 20)
            yara_matches = features[0]
            yara_bonus = min(yara_matches * 2, 15)
            
            result["heuristic_score"] = min(int(base_score + threats_bonus + yara_bonus), 100)
            result["heuristic_risk_level"] = predicted_level
            result["confidence"] = float(max(probabilities))
        except Exception as e:
            logger.warning(f"Heuristic scoring error: {str(e)}")
            threats = analysis_result.get("threats", [])
            result["heuristic_score"] = min(len(threats) * 10, 100)
            result["heuristic_risk_level"] = "Medium" if threats else "Low"
        
        return result


# Backward-compatible alias
AIScoringEngine = HeuristicScorer

