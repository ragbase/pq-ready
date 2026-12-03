# Invented example for tests.
FROM golang:1.22 AS build
WORKDIR /src
COPY . .
RUN go build -o /app .

FROM python:3.12-slim-bookworm
COPY --from=build /app /app

FROM build AS tools
FROM alpine:3.22
