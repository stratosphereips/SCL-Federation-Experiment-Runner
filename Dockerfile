FROM python:3.12-alpine

RUN apk add --no-cache docker-cli docker-cli-compose pigz

WORKDIR /app

COPY app.py /app/app.py
COPY visualizer.py /app/visualizer.py

# Live federated-metrics visualization (musllinux wheels; no build needed).
RUN pip install --no-cache-dir numpy matplotlib

EXPOSE 9003

CMD ["python", "/app/app.py"]
