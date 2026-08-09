FROM python:3.13-slim
WORKDIR /app
COPY requirements.txt requirements.lock.txt ./
RUN pip install --no-cache-dir -r requirements.lock.txt
COPY app.py run.py ./
RUN mkdir -p /data/wazuh && useradd --system --uid 10001 --home /nonexistent --shell /usr/sbin/nologin drs && chown -R drs:drs /data /app
USER drs
EXPOSE 8088
CMD ["python","run.py"]
