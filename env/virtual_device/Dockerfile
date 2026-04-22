
FROM python:3.12-slim
#FROM debian:trixie-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Old
COPY . .

# New common dist
#COPY ../../virtual_devices/* .

CMD ["python", "main.py"]

# docker build -t test_device . -no-cache
# docker run test_device
# docker run -it test_device