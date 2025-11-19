import numpy as np
from sklearn.ensemble import IsolationForest
from tensorflow.keras.models import Sequential
from tensorflow.keras.layers import Dense
from tensorflow.keras.optimizers import Adam


class IsolationForestDetector:
    def __init__(self):
        self.model = IsolationForest(n_estimators=150, contamination='auto')
        self.trained = False

    def partial_fit(self, X):
        if not self.trained:
            self.model.fit(X)
            self.trained = True
        else:
            self.model.fit(np.vstack([self.model.estimators_samples_, X]))

    def save(self, path):
        import joblib
        joblib.dump(self.model, path)

    def load(self, path):
        import joblib
        self.model = joblib.load(path)
        self.trained = True

    def score(self, X):
        return -1 * self.model.score_samples(X)[0]


class AutoencoderDetector:
    def __init__(self, input_dim=20):
        self.input_dim = input_dim
        self.model = self._build()
        self.trained = False

    def _build(self):
        m = Sequential([
            Dense(16, activation='relu', input_dim=self.input_dim),
            Dense(8, activation='relu'),
            Dense(16, activation='relu'),
            Dense(self.input_dim, activation='linear'),
        ])
        m.compile(optimizer=Adam(0.001), loss='mse')
        return m

    def partial_fit(self, X):
        if X.shape[1] != self.input_dim:
            # auto-detect first time
            self.input_dim = X.shape[1]
            self.model = self._build()

        self.model.fit(X, X, epochs=1, batch_size=8, verbose=0)
        self.trained = True

    def score(self, X):
        recon = self.model.predict(X, verbose=0)
        return float(np.mean(np.square(X - recon)))
