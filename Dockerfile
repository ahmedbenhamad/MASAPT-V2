FROM python:3.8-slim-bullseye

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    nmap \
    sqlmap \
    git \
    build-essential \
    libxml2-dev \
    libxslt1-dev \
    zlib1g-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/masapt

# Copy project files
COPY . .

# Install Python dependencies
RUN pip install --no-cache-dir -r requirements.txt

# Make scripts executable
RUN chmod +x masapt masapt-docker

# NO ENTRYPOINT — let docker-compose control what runs
# Default: keep container alive
CMD ["tail", "-f", "/dev/null"]