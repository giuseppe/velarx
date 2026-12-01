# SPDX-License-Identifier: Apache-2.0
ARG BASE=localhost:5000/alpine:chunked
FROM ${BASE}
ARG GREETING=hello
RUN echo "$GREETING from the build" > /greeting
CMD ["sh", "-c", "cat /greeting; echo web-started; trap 'exit 0' TERM; sleep 3600 & wait"]
