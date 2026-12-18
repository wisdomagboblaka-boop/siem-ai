"""
Entraînement des 3 modèles IA
Analogie : faire apprendre nos 3 détectives avant de les mettre au travail
"""
import pandas as pd
import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report
from sklearn.preprocessing import StandardScaler
import joblib
import os

print("🤖 Démarrage de l'entraînement des modèles IA...")
print("="*50)

os.makedirs('/app/models', exist_ok=True)

# ============================================================
# MODÈLE 1 : ISOLATION FOREST (Détection d'anomalies réseau)
# ============================================================
print("\n📊 Modèle 1 : Isolation Forest (Détection d'intrusion)")
print("   Analogie : apprendre ce qu'est un comportement normal")

df_net = pd.read_csv('/app/data/network_training.csv')

# Features utilisées pour la détection
features = ['duration', 'bytes_sent', 'bytes_received',
            'packets', 'dest_port', 'conn_count']

X_net = df_net[features]

# Normaliser les données (mettre tout sur la même échelle)
# Analogie : convertir km, kg, litres en une unité commune
scaler = StandardScaler()
X_scaled = scaler.fit_transform(X_net)

# Entraîner Isolation Forest
# contamination=0.1 = on s'attend à 10% d'anomalies
isolation_forest = IsolationForest(
    n_estimators=100,      # 100 arbres d'isolation
    contamination=0.1,     # 10% de données suspectes attendues
    random_state=42
)
isolation_forest.fit(X_scaled)

# Sauvegarder le modèle et le scaler
joblib.dump(isolation_forest, '/app/models/isolation_forest.pkl')
joblib.dump(scaler, '/app/models/network_scaler.pkl')
print("   ✅ Isolation Forest entraîné et sauvegardé !")

# ============================================================
# MODÈLE 2 : RANDOM FOREST (Classification exfiltration)
# ============================================================
print("\n📊 Modèle 2 : Random Forest (Détection d'exfiltration)")
print("   Analogie : 100 juges qui votent ensemble")

X = df_net[features]
y = df_net['label']

# Diviser : 80% pour apprendre, 20% pour tester
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42
)

# Entraîner Random Forest
random_forest = RandomForestClassifier(
    n_estimators=100,    # 100 arbres qui votent
    max_depth=10,        # Profondeur max de chaque arbre
    random_state=42
)
random_forest.fit(X_train, y_train)

# Évaluer les performances
y_pred = random_forest.predict(X_test)
print("\n   📈 Performances du modèle :")
print(classification_report(y_test, y_pred,
      target_names=['Normal', 'Attaque']))

joblib.dump(random_forest, '/app/models/random_forest.pkl')
print("   ✅ Random Forest entraîné et sauvegardé !")

# ============================================================
# MODÈLE 3 : NLP (Détection de phishing)
# ============================================================
print("\n📊 Modèle 3 : NLP - Régression Logistique (Phishing)")
print("   Analogie : expert qui reconnaît les emails frauduleux")

df_emails = pd.read_csv('/app/data/email_training.csv')

# TF-IDF : transformer le texte en chiffres
# Analogie : compter la fréquence des mots importants
tfidf = TfidfVectorizer(
    max_features=500,    # Garder les 500 mots les plus importants
    ngram_range=(1, 2),  # Mots seuls ET paires de mots
    lowercase=True,
    strip_accents='unicode'
)

X_text = tfidf.fit_transform(df_emails['text'])
y_text = df_emails['label']

X_train_t, X_test_t, y_train_t, y_test_t = train_test_split(
    X_text, y_text, test_size=0.2, random_state=42
)

# Régression Logistique pour classifier
nlp_model = LogisticRegression(max_iter=1000, random_state=42)
nlp_model.fit(X_train_t, y_train_t)

y_pred_t = nlp_model.predict(X_test_t)
print("\n   📈 Performances du modèle :")
print(classification_report(y_test_t, y_pred_t,
      target_names=['Normal', 'Phishing']))

joblib.dump(nlp_model, '/app/models/nlp_model.pkl')
joblib.dump(tfidf, '/app/models/tfidf_vectorizer.pkl')
print("   ✅ Modèle NLP entraîné et sauvegardé !")

print("\n" + "="*50)
print("🎉 Tous les modèles sont entraînés et prêts !")
print("   📁 Modèles sauvegardés dans /app/models/")
