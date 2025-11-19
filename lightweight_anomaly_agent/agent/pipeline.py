# agent/pipeline.py
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor
from sklearn.preprocessing import StandardScaler
from tensorflow.keras import models, layers


# -----------------------------------------------------
# Build a small autoencoder for anomaly detection
# -----------------------------------------------------
def build_autoencoder(input_dim):
    model = models.Sequential([
        layers.Input(shape=(input_dim,)),
        layers.Dense(16, activation='relu'),
        layers.Dense(8, activation='relu'),
        layers.Dense(16, activation='relu'),
        layers.Dense(input_dim, activation='linear')  # reconstruction layer
    ])

    model.compile(optimizer="adam", loss="mse")
    return model


# -----------------------------------------------------
# Main Agent class used by live capture & Streamlit
# -----------------------------------------------------
class Agent:
    def __init__(self, model_name="if"):
        """
        model_name options: "if", "lof", "ae"
        """
        self.model_name = model_name
        self.scaler = StandardScaler()

        self.model = None
        self.input_dim = 4        # vector: [src, dst, length, proto]
        self.ae_trained = False

        self.baseline_collected = False


    # -------------------------------------------------
    # Fit baseline (first 30+ packets)
    # -------------------------------------------------
    def fit_baseline(self, baseline_vectors):
        """
        Train the model on baseline data.
        Called before live detection starts.
        """
        baseline_vectors = np.array(baseline_vectors)

        # Fit scaler
        self.scaler.fit(baseline_vectors)
        scaled = self.scaler.transform(baseline_vectors)

        # Choose model
        if self.model_name == "if":
            self.model = IsolationForest(contamination=0.05)
            self.model.fit(scaled)

        elif self.model_name == "lof":
            # LOF doesn't have fit for inference mode
            # but we still run fit to initialize
            self.model = LocalOutlierFactor(n_neighbors=20, novelty=True)
            self.model.fit(scaled)

        elif self.model_name == "ae":
            self.model = build_autoencoder(self.input_dim)
            self.model.fit(
                scaled,
                scaled,
                epochs=12,
                batch_size=16,
                verbose=0
            )
            self.ae_trained = True

        else:
            raise ValueError(f"Unknown model name: {self.model_name}")

        self.baseline_collected = True


    # -------------------------------------------------
    # Predict anomaly score for a single packet vector
    # -------------------------------------------------
    def predict_packet(self, vec):
        """
        vec: raw numeric vector [src_port, dst_port, length, proto]
        """
        vec = np.array(vec).reshape(1, -1)

        # Scale
        scaled = self.scaler.transform(vec)

        # -------------------------------------------------
        # Isolation Forest
        # -------------------------------------------------
        if self.model_name == "if":
            score = -self.model.decision_function(scaled)[0]

        # -------------------------------------------------
        # Local Outlier Factor (novelty mode)
        # -------------------------------------------------
        elif self.model_name == "lof":
            score = -self.model.decision_function(scaled)[0]

        # -------------------------------------------------
        # Autoencoder reconstruction error
        # -------------------------------------------------
        elif self.model_name == "ae":
            recon = self.model.predict(scaled, verbose=0)
            score = np.mean((scaled - recon) ** 2)

        else:
            raise ValueError("Invalid model_name")

        # -------------------------------------------------
        # Scoring → action mapping
        # -------------------------------------------------
        if score < 0.02:
            action = "IGNORE"
        elif score < 0.15:
            action = "BLOCK"
        else:
            action = "ALERT"

        return {
            "score": float(score),
            "action": action
        }


    # -------------------------------------------------
    # Streamlit/CLI wrapper
    # Returns: (score, action)
    # -------------------------------------------------
    def predict(self, vec):
        result = self.predict_packet(vec)
        return result["score"], result["action"]
