// in src/main/java/org/apereo/cas/services/OtpInsensitiveRegisteredServiceMatchingStrategy.java
package org.apereo.cas.services;

import java.net.URLDecoder;
import java.nio.charset.Charset;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.fasterxml.jackson.annotation.JsonInclude;

import lombok.EqualsAndHashCode;
import lombok.RequiredArgsConstructor;
import lombok.ToString;
import lombok.experimental.Accessors;

@ToString
@RequiredArgsConstructor
@EqualsAndHashCode
@Accessors(chain = true)
@JsonInclude(JsonInclude.Include.NON_DEFAULT)
public class OtpInsensitiveRegisteredServiceMatchingStrategy<T extends RegisteredServiceMatchingStrategy>
        implements RegisteredServiceMatchingStrategy {
    private static final long serialVersionUID = -3821207103978076451L;

    private final T registeredServiceMatchingStrategy;
    // remplacer par l'adresse du serveur esup-otp-cas-server
    private static final Pattern otpPattern = Pattern.compile("^https?://cas(-test)?[.]univ-paris1[.]fr/otp/login-[a-z0-f]*[?]service=");

    @Override
    public boolean matches(RegisteredService registeredService, String serviceId) {
        if (registeredServiceMatchingStrategy.matches(registeredService, serviceId)) {
            return true;
        }

        return getTartgetUri(serviceId) //
                .map(uri -> registeredServiceMatchingStrategy.matches(registeredService, uri)) //
                .orElse(false); //
    }

    public Optional<String> getTartgetUri(String serviceId) {
        Matcher matcher = otpPattern.matcher(serviceId);
        if (!matcher.find()) {
            return Optional.empty();
        }
        String encodedURI = matcher.replaceFirst(""); // on supprime tout jusqu'à "?service="
        String decodedURI = URLDecoder.decode(encodedURI, Charset.defaultCharset()); // on convertit les "%2F" en "/"

        return Optional.of(decodedURI);
    }
}
