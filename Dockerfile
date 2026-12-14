FROM maven:3.9-eclipse-temurin-21 AS build
WORKDIR /app
COPY pom.xml .
COPY src src
# Tests need a database, so they run in CI rather than in the image build.
RUN --mount=type=cache,target=/root/.m2 mvn -B -q package -DskipTests

FROM eclipse-temurin:21-jre
RUN useradd --system --no-create-home --uid 10001 app
COPY --from=build /app/target/webhook-relay.jar /app.jar
USER 10001
ENTRYPOINT ["java", "-jar", "/app.jar"]
