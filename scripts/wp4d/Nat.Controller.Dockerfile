# Use the same approved immutable Lambda base as the shared controller.
ARG BASE
FROM ${BASE}
COPY scripts/wp4d/runtime.py /var/task/runtime.py
COPY scripts/wp4d/installed.py /var/task/installed.py
COPY scripts/wp4d/nat_entrypoint.py /var/task/nat_entrypoint.py
RUN python3 -c "import boto3, awslambdaric"
CMD ["nat_entrypoint.handler"]
