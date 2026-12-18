FROM python:3.11-slim

# python:3.11-slim n'inclut pas iptables par défaut
RUN apt-get update && \
    apt-get install -y --no-install-recommends iptables && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py db.py .

EXPOSE 9000

CMD ["python", "app.py"]
