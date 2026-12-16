# OPC UA laboratoriyası üçün ümumi Python imici (server, klient, dashboard, monitorinq, MITM proksi)
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_ROOT_USER_ACTION=ignore \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# asyncua - açıq mənbəli OPC UA kitabxanası (IEC 62541); aiohttp - veb dashboard üçün
RUN pip install --no-cache-dir asyncua==2.2.0 "aiohttp>=3.10,<4"

WORKDIR /app
