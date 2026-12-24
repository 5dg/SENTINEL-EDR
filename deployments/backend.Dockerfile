FROM golang:1.26-alpine AS build
WORKDIR /src

COPY go.work ./
COPY backend/go.mod backend/go.sum backend/
COPY detection/go.mod detection/go.sum detection/
RUN cd detection && go mod download

COPY backend backend
COPY detection detection
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/sentinel-api ./backend/cmd/sentinel-api

FROM alpine:3.22
RUN addgroup -S sentinel && adduser -S -G sentinel sentinel
WORKDIR /app
COPY --from=build /out/sentinel-api /app/sentinel-api
COPY detection/rules /app/rules
USER sentinel
EXPOSE 8080
ENV SENTINEL_ADDR=:8080 \
    SENTINEL_RULES_DIR=/app/rules
ENTRYPOINT ["/app/sentinel-api"]
