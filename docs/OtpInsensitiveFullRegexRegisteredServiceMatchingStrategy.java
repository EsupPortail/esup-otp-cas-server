// in src/main/java/org/apereo/cas/services/OtpInsensitiveFullRegexRegisteredServiceMatchingStrategy.java
package org.apereo.cas.services;

public class OtpInsensitiveFullRegexRegisteredServiceMatchingStrategy
        extends OtpInsensitiveRegisteredServiceMatchingStrategy<FullRegexRegisteredServiceMatchingStrategy> {
    private static final long serialVersionUID = 5943525375695821307L;

    public OtpInsensitiveFullRegexRegisteredServiceMatchingStrategy() {
        super(new FullRegexRegisteredServiceMatchingStrategy());
    }
}
