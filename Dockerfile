# Used by Railway. Standard library only, so no pip install is needed.
FROM python:3.12-slim
WORKDIR /app
COPY src ./src
COPY sample-data ./sample-data
ENV PYTHONUNBUFFERED=1
CMD ["python", "src/web_app.py"]
