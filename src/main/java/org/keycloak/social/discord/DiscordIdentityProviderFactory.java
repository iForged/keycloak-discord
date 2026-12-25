/*
 * Copyright 2018 Red Hat, Inc. and/or its affiliates
 * and other contributors as indicated by the @author tags.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.keycloak.social.discord;

import org.keycloak.broker.oidc.OAuth2IdentityProviderConfig;
import org.keycloak.broker.provider.AbstractIdentityProviderFactory;
import org.keycloak.broker.social.SocialIdentityProviderFactory;
import org.keycloak.models.IdentityProviderModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.provider.ProviderConfigurationBuilder;

import java.util.ArrayList;
import java.util.List;

public class DiscordIdentityProviderFactory extends AbstractIdentityProviderFactory<DiscordIdentityProvider>
        implements SocialIdentityProviderFactory<DiscordIdentityProvider> {

    public static final String PROVIDER_ID = "discord";

    public String getName() {
        return "Discord";
    }

    public DiscordIdentityProvider create(KeycloakSession session, IdentityProviderModel model) {
        return new DiscordIdentityProvider(session, new DiscordIdentityProviderConfig(model));
    }

    public DiscordIdentityProviderConfig createConfig() {
        return new DiscordIdentityProviderConfig();
    }

    public List<ProviderConfigProperty> getConfigProperties() {
        List<ProviderConfigProperty> props = new ArrayList<>(super.getConfigProperties());
        props.removeIf(p -> "acceptsPromptNoneForwardFromClient".equals(p.getName()));

        props.addAll(ProviderConfigurationBuilder.create()
                .property()
                .name(DiscordIdentityProviderConfig.ALLOWED_GUILDS)
                .type(ProviderConfigProperty.STRING_TYPE)
                .label("Guild Id(s) to allow federation")
                .helpText("If you want to allow federation for specific guild, enter the guild id. Please use a comma as a separator for multiple guilds.")
                .add()
                .property()
                .name(DiscordIdentityProviderConfig.DISCORD_ROLE_MAPPING)
                .type(ProviderConfigProperty.TEXT_TYPE)
                .label("Discord Role Mapping")
                .helpText("Multiline mapping: guild_id:role_id:group_name_in_keycloak\n" +
                        "Examples:\n" +
                        "#Guild1\n" +
                        "1111111111111111111:2222222222222222222:Guild1Admin\n" +
                        "1111111111111111111:3333333333333333333:Guild1User\n" +
                        "#Guild2 — everyone (use guild ID as role ID to match all members)\n" +
                        "1307843121031282738:1307843121031282738:Guild2Member\n" +
                        "------------------------------------\n" +
                        "\n# Lines starting with # are comments\nEmpty lines ignored")
                .add()
                .property()
                .name(DiscordIdentityProviderConfig.PROMPT_NONE)
                .type(ProviderConfigProperty.BOOLEAN_TYPE)
                .label("Skip Discord prompt (prompt=none)")
                .helpText("If enabled, adds 'prompt=none' to the authorization URL. " +
                        "Works only if the user is already authenticated in Discord. " +
                        "If not authenticated, Discord returns consent_required error.")
                .defaultValue(Boolean.FALSE)
                .add()
                .property()
                .name(DiscordIdentityProviderConfig.BOT_TOKEN)
                .type(ProviderConfigProperty.PASSWORD)
                .secret(true)
                .label("Bot token")
                .helpText("Token of the Discord bot. The 'Discord Guild Picker' authenticator uses it to read the guilds the bot has joined. " +
                        "Prefer a Vault reference such as ${vault.discord_bot_token}. Inline tokens may be visible " +
                        "in provider settings and realm exports. Setting this adds the 'guilds' scope.")
                .add()
                .build());

        return props;
    }

    public String getId() {
        return PROVIDER_ID;
    }
}
