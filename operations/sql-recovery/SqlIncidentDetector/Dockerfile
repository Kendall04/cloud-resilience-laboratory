ARG LAMBDA_BASE_IMAGE
FROM mcr.microsoft.com/dotnet/sdk:10.0.402@sha256:3a48280a9a7c6276c3eeaba1efa6a08820f18c84fb9e6274c187719ecfaf9fbc AS build
WORKDIR /src
COPY SqlIncidentDetector.csproj packages.lock.json ./
RUN dotnet restore --locked-mode
COPY *.cs ./
RUN dotnet publish --no-restore -c Release -o /out

FROM ${LAMBDA_BASE_IMAGE}
COPY --from=build /out/ ${LAMBDA_TASK_ROOT}/
COPY --chmod=0755 with-sql-ca.sh ${LAMBDA_TASK_ROOT}/with-sql-ca.sh
ENTRYPOINT ["/var/task/with-sql-ca.sh", "/lambda-entrypoint.sh"]
CMD ["SqlIncidentDetector::SqlIncidentDetector.Function::Handle"]
