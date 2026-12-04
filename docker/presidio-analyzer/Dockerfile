# Presidio analyzer with English + German spaCy models and project-specific recognizers.
ARG PRESIDIO_IMAGE=mcr.microsoft.com/presidio-analyzer:latest
FROM ${PRESIDIO_IMAGE}

USER root
COPY nlp-config.yaml analyzer.yaml recognizers.yaml /app/conf/
ENV NLP_CONF_FILE=/app/conf/nlp-config.yaml \
    ANALYZER_CONF_FILE=/app/conf/analyzer.yaml \
    RECOGNIZER_REGISTRY_CONF_FILE=/app/conf/recognizers.yaml
# Downloads every spaCy model listed in the NLP config (en_core_web_lg is already present).
RUN poetry run python install_nlp_models.py --conf_file "${NLP_CONF_FILE}" \
    && chown -R 1001:1001 /app/conf
USER 1001
