FROM python:3.13-slim
WORKDIR /app
RUN python -m pip install --no-cache-dir 'psycopg[binary]>=3.2,<4' 'Scrapy>=2.13,<3'
COPY bevakare.py public_search.py index.html manual.html ./
ENV PORT=8764 PYTHONUNBUFFERED=1
EXPOSE 8764
CMD ["python", "bevakare.py"]
