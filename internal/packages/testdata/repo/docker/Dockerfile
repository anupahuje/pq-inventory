ARG BASE=alpine
FROM --platform=$BUILDPLATFORM golang:1.23-alpine AS build
RUN go build ./...

FROM node:22-bookworm-slim AS web
FROM docker.io/library/node:24.4.1 AS web24
FROM node:24.11.0
FROM registry.example/mirror/eclipse-temurin:21-jre AS java
FROM eclipse-temurin:25.0.1_8-jdk
FROM debian:bookworm-slim@sha256:0000000000000000000000000000000000000000000000000000000000000000
FROM $BASE
FROM build AS final
FROM scratch
FROM example.com/acme/internal-tool:3
