# keycloak-discord

Sign in to Keycloak with Discord using OAuth 2.0. This project is a maintained
fork of [wadahiro/keycloak-discord](https://github.com/wadahiro/keycloak-discord).

- Built for Java 21 and Keycloak 26.8.4.
- Supports `prompt=none` for returning Discord users.
- Can restrict sign-in to members of selected Discord servers and map Discord roles to Keycloak groups.

## Install

Download the JAR and its matching `.jar.sigstore.json` file from the same
[GitHub release](https://github.com/iForged/keycloak-discord/releases).
GitHub Actions signs each new release automatically. You can verify the JAR
with [Cosign 3](https://docs.sigstore.dev/cosign/system_config/installation/).

### Verify the JAR

Open Bash in the download directory and replace `v1.4.1` with the exact release tag.
For a release published manually on GitHub, set `REF="refs/tags/$TAG"` instead.

```bash
TAG=v1.4.1
REF=refs/heads/master
JAR="keycloak-discord-${TAG#v}.jar"

cosign verify-blob "$JAR" \
  --bundle "$JAR.sigstore.json" \
  --certificate-identity "https://github.com/iForged/keycloak-discord/.github/workflows/upload-jar.yml@$REF" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

When Cosign prints `Verified OK`, copy only the JAR to `$KEYCLOAK_HOME/providers`.
If verification fails, stop and check the release tag and downloaded files.
Older releases may lack a signature bundle.

## Setup

1. In the Keycloak Admin Console, open your realm and go to **Identity providers → Add provider → Discord**. Copy the redirect URI shown by Keycloak.
2. In the [Discord Developer Portal](https://discord.com/developers/applications), create or select an application. Under **OAuth2**, add the redirect URI and save it.
3. Enter the application's **Client ID** and **Client Secret** in Keycloak.
4. To restrict sign-in, enter a comma-separated list of guild IDs. Users must belong to at least one of those servers.
5. Optionally enable **Skip Discord prompt** for returning users. Save the provider and test sign-in.

Since v0.3.0, the `master` realm requires no additional theme setup.

## Guild Picker

Discord Guild Picker lets users choose an active server after signing in.
It lists servers that both the user and your Discord bot have joined.

| Shared servers | Guild required off | Guild required on |
| --- | --- | --- |
| None | Continue without a selection | Deny sign-in |
| One | Select automatically | Select automatically |
| Multiple | Choose a server or skip | Choose a server |

### Configure Guild Picker

1. Add your Discord bot to the servers you want to make available.
2. In **Identity providers → Discord**, configure **Bot token**. This adds the `guilds` scope to the default scopes.
3. In **Authentication**, create a flow and add **Discord Guild Picker** as a **Required** step. Enable **Guild required** in the step settings if users must select a server.
4. In the Discord provider's advanced settings, set **Post login flow** to the new flow.
5. To include the selection in client tokens, add a **User Session Note** mapper for each value you need.

| User session note | Example token claim |
| --- | --- |
| `discord.guild.id` | `discord_guild_id` |
| `discord.guild.name` | `discord_guild_name` |

**Bot token storage.** If you use [Keycloak Vault](https://www.keycloak.org/server/vault),
enter a reference such as `${vault.discord_bot_token}`. If the reference cannot be resolved,
Guild Picker stops with a configuration error. You can also enter the token directly.
In that case, restrict access to provider settings and realm exports because they may
contain the token. Leave the field empty if you do not use Guild Picker.

### Custom themes

The login template `discord-select-guild.ftl` receives two attributes.

- `guilds` contains a list of objects with `id`, `name` and an optional `icon` URL.
- `guildRequired` indicates whether the user must select a server.

The form posts `guild=<id>`. If `guildRequired` is false, the form can post `skip=true` to continue without a guild.

## Login without email

By default, the provider requests the scopes `identify email`, and adds `guilds` and `guilds.members.read` when necessary.
The "Scopes" setting of the identity provider replaces these scopes completely.
To log in without email, set "Scopes" to `identify guilds`. Keep `guilds` if you use the guild picker or allowed guilds,
and add `guilds.members.read` if you use the role mapping.
Then, in Realm settings → User profile, make `email`, `firstName` and `lastName` optional.
Discord does not supply names, so without this step Keycloak asks the user to complete the profile at the first login.

## Docker Deployment (Recommended)

[Verify the JAR](#verify-the-jar), then copy it into the Docker build context as
`keycloak-discord.jar`.

```dockerfile
FROM quay.io/keycloak/keycloak:26.8.4

USER root

# Optional: if you have custom CA certificates (e.g. for LDAP SSL)
# COPY data/ssl/LDAPssl.cer /etc/pki/ca-trust/source/anchors/
# RUN update-ca-trust

USER 1000

COPY --chown=1000:0 keycloak-discord.jar /opt/keycloak/providers/keycloak-discord.jar

# Build optimized image with the provider
RUN /opt/keycloak/bin/kc.sh build

# Run Keycloak
ENTRYPOINT ["/opt/keycloak/bin/kc.sh"]
CMD ["start", "--optimized"]
```

Mount your own `conf/keycloak.conf` or use environment variables for configuration.

## Build from source

Clone this repository and run `mvn package` from the project root.
Maven writes the JAR to `target/keycloak-discord-<version>.jar`.

## Licence

[Apache License, Version 2.0](https://www.apache.org/licenses/LICENSE-2.0)

## Credits

[Hiroyuki Wada](https://github.com/wadahiro) created the original extension.
[iForged](https://github.com/iForged) maintains this fork.