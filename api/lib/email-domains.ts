/**
 * Checks an email address against the comma-separated list of allowed domains
 * from the instance settings. An empty list allows every domain.
 */
export const isEmailDomainAllowed = (
    email: string,
    allowedDomains: string | null | undefined
): boolean => {
    const domains = (allowedDomains ?? '')
        .split(',')
        .map((domain) => domain.trim().toLowerCase())
        .filter((domain) => domain.length > 0);

    if (domains.length === 0) {
        return true;
    }

    const emailDomain = email.split('@')[1]?.toLowerCase();
    return !!emailDomain && domains.includes(emailDomain);
};
