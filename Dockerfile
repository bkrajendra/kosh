# Single static-asset-free binary in a minimal runtime image.
FROM rust:1-slim AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY templates ./templates
COPY static ./static
# Workspace member manifest; only the server crate is compiled here.
COPY src-tauri ./src-tauri
RUN cargo build --release --locked

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/ldap-explorer /ldap-explorer
# Inside a container the app must listen on all interfaces to be reachable.
# This is an explicit deployment decision (plain HTTP + plain LDAP): publish the
# port only on localhost or a trusted administration network, e.g.
#   docker run -p 127.0.0.1:8080:8080 ldap-explorer
ENV APP_HOST=0.0.0.0 \
    APP_ALLOW_REMOTE=true \
    APP_PORT=8080
EXPOSE 8080
USER nonroot
ENTRYPOINT ["/ldap-explorer"]
