FROM docker.io/library/python:3.12-slim AS fonty
ENV PIP_ROOT_USER_ACTION=ignore PIP_DISABLE_PIP_VERSION_CHECK=1
# statyczne TTF Manrope (400/700) do raportu PDF z dołączonych woff2; narzędzia tylko w tym etapie
RUN pip install --no-cache-dir fonttools==4.69.1 brotli==1.2.1
COPY panel/app/static/fonty /zrodlo
COPY panel/narzedzia/fonty_pdf.py /fonty_pdf.py
RUN python /fonty_pdf.py /zrodlo /fonty_pdf

FROM docker.io/library/python:3.12-slim
ENV PIP_ROOT_USER_ACTION=ignore PIP_DISABLE_PIP_VERSION_CHECK=1
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 GTZ_DANE=/dane GTZ_GNIAZDO=/run/gtz/wykonawca.sock TZ=Europe/Warsaw
WORKDIR /app
COPY panel/requirements.txt .
# 1.0.0-rc13: pip z obrazu bazowego ma znane podatności (pip-audit), podniesiony przed instalacją zależności
RUN pip install --no-cache-dir --upgrade pip==26.2 && pip install --no-cache-dir -r requirements.txt
COPY panel/app ./app
COPY --from=fonty /fonty_pdf ./app/fonty_pdf
COPY lab ./lab
COPY panel/tests ./tests
COPY wykonawca/wykonawca.py ./wykonawca/wykonawca.py
USER 1000:1000
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s CMD ["python", "-m", "app.zdrowie"]
CMD ["uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8000", "--proxy-headers", "--no-server-header"]
