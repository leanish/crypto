/*
 * Copyright (c) 2026 Leandro Aguiar
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */
package io.github.leanish.crypto;

import java.time.DateTimeException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map.Entry;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

import tools.jackson.core.JacksonException;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.core.json.JsonFactory;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Reads a keyset document and refuses whatever isn't exactly as documented. Messages say where the problem is, and quote
 * only valid key ids. What the JSON parser says is left out, because it may quote the document.
 */
final class KeysetParser {

    private static final JsonMapper MAPPER = JsonMapper
            .builder(JsonFactory.builder().enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION).build())
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
            .build();
    private static final Pattern INSTANT = Pattern.compile(
            "[0-9]{4}-[0-9]{2}-[0-9]{2}T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](\\.[0-9]{1,9})?Z");

    private KeysetParser() { }

    static Keyset parse(String json) {
        JsonNode document = requireFields(read(json), "the document", Set.of("version", "encryption"), Set.of("ids"));
        JsonNode version = document.get("version");
        require(version.isInt() && version.intValue() == 1, "its version isn't 1");
        List<EncryptionKey> encryptionKeys = encryptionKeys(document.get("encryption"));
        Optional<IdKey> idKey = Optional.ofNullable(document.get("ids")).map(KeysetParser::idKey);
        requireDistinct(encryptionKeys, idKey);
        return new Keyset(encryptionKeys, idKey);
    }

    private static JsonNode read(String json) {
        try {
            return MAPPER.readTree(json);
        } catch (JacksonException e) {
            throw invalid("it isn't one JSON value without repeated names");
        }
    }

    private static List<EncryptionKey> encryptionKeys(JsonNode section) {
        JsonNode keys = requireFields(section, "'encryption'", Set.of("keys"), Set.of()).get("keys");
        require(keys.isObject() && !keys.isEmpty(), "'encryption' has no keys");
        return keys.properties().stream().map(KeysetParser::encryptionKey).toList();
    }

    private static EncryptionKey encryptionKey(Entry<String, JsonNode> entry) {
        String id = requireKeyId(entry.getKey());
        JsonNode key = requireFields(entry.getValue(), "key " + id, Set.of("material", "primaryFrom"), Set.of());
        return new EncryptionKey(id, material(key.get("material"), id), primaryFrom(key.get("primaryFrom"), id));
    }

    private static IdKey idKey(JsonNode section) {
        JsonNode ids = requireFields(section, "'ids'", Set.of("primary", "keys"), Set.of());
        JsonNode keys = ids.get("keys");
        require(keys.isObject() && keys.size() == 1, "'ids' doesn't have exactly one key");
        Entry<String, JsonNode> only = keys.properties().iterator().next();
        String id = requireKeyId(only.getKey());
        JsonNode primary = ids.get("primary");
        require(primary.isString() && primary.stringValue().equals(id), "the primary of 'ids' isn't its key");
        return new IdKey(id, material(only.getValue(), id));
    }

    private static KeyMaterial material(JsonNode material, String id) {
        return Optional.of(material).filter(JsonNode::isString).map(JsonNode::stringValue)
                .flatMap(KeyMaterial::parse)
                .orElseThrow(() -> invalid("the material of key " + id + " isn't 32 bytes in Base64URL without padding"));
    }

    private static Instant primaryFrom(JsonNode primaryFrom, String id) {
        String text = primaryFrom.isString() ? primaryFrom.stringValue() : "";
        String problem = "the primaryFrom of key " + id + " isn't an instant like 2026-12-01T00:00:00Z";
        require(INSTANT.matcher(text).matches(), problem);
        try {
            return Instant.parse(text);
        } catch (DateTimeException e) {
            throw invalid(problem);
        }
    }

    private static void requireDistinct(List<EncryptionKey> encryptionKeys, Optional<IdKey> idKey) {
        Set<Instant> instants = new HashSet<>();
        Set<KeyMaterial> materials = new HashSet<>();
        for (EncryptionKey key : encryptionKeys) {
            require(instants.add(key.primaryFrom()), "key " + key.id() + " has the primaryFrom of another key");
            require(materials.add(key.material()), "key " + key.id() + " has the material of another key");
        }
        idKey.ifPresent(key -> {
            require(encryptionKeys.stream().noneMatch(other -> other.id().equals(key.id())),
                    "key " + key.id() + " is in both sections");
            require(materials.add(key.material()), "key " + key.id() + " has the material of another key");
        });
    }

    private static String requireKeyId(String id) {
        require(KeyIds.isValid(id), "a key id isn't 1 to 16 characters from a-z and 0-9");
        return id;
    }

    /** Anything but an object has no fields, so it is refused too. */
    private static JsonNode requireFields(JsonNode node, String where, Set<String> required, Set<String> optional) {
        List<String> missing = new ArrayList<>(required);
        for (String name : node.propertyNames()) {
            require(required.contains(name) || optional.contains(name), where + " has an unknown field");
            missing.remove(name);
        }
        require(missing.isEmpty(), where + " isn't an object with all its fields");
        return node;
    }

    private static void require(boolean valid, String problem) {
        if (!valid) {
            throw invalid(problem);
        }
    }

    private static KeyConfigurationException invalid(String problem) {
        return new KeyConfigurationException("The keyset is invalid: " + problem);
    }
}
