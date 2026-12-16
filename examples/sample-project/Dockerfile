FROM python:3.12-slim AS build
WORKDIR /src
COPY requirements.txt .
RUN pip install --require-hashes -r requirements.txt

FROM build AS test
RUN python -m pytest

FROM node AS assets
RUN npm ci && npm run build

FROM gcr.io/distroless/python3-debian12@sha256:ea3e6869841f102bdb95fc7358ad94097770136193d88ac06a56a1c5a318d613
COPY --from=build /src /app
