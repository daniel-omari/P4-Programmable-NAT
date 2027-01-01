# The controller. The project folder is mounted at /app (see docker-compose.yml).
FROM python:3.13-slim
COPY requirements.txt /tmp/
RUN pip install --no-cache-dir -r /tmp/requirements.txt
WORKDIR /app
CMD ["python", "-u", "controller.py"]
