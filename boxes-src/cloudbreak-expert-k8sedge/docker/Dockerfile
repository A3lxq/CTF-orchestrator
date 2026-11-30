FROM eclipse-temurin:17-jdk AS build
COPY docker/app/src/App.java /src/App.java
COPY docker/app/src/SyncTask.java /src/SyncTask.java
RUN javac -d /classes /src/App.java /src/SyncTask.java

FROM eclipse-temurin:17-jre
RUN apt-get update -qq && apt-get install -y --no-install-recommends -qq openssl \
    && rm -rf /var/lib/apt/lists/*
RUN mkdir -p /opt/app/data
COPY --from=build /classes /opt/app/classes

COPY docker/entrypoint.sh /opt/entrypoint.sh
RUN chmod +x /opt/entrypoint.sh

EXPOSE 5000

ENTRYPOINT ["/opt/entrypoint.sh"]
