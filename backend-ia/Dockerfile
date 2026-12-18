FROM python:3.11-slim

WORKDIR /app

# Copier et installer les dépendances
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copier le code
COPY . .

# Créer les dossiers nécessaires
RUN mkdir -p /app/models /app/data /app/logs

# Port d'écoute de l'API Flask
EXPOSE 5000

# Démarrer l'application
CMD ["python", "app.py"]
