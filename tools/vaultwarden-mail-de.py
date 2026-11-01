#!/usr/bin/python3
"""Deutsche Mail-Vorlagen für Vaultwarden erzeugen.

Liest die englischen Vorlagen aus dem Quellcode von Vaultwarden
(src/static/templates/email, Version wie im Image) und ersetzt die Sätze
nach der Tabelle unten; Handlebars-Ausdrücke und HTML bleiben unverändert.
Ergebnis: module/vorlagen/de/email/*.hbs (ohne Kopf und Fuß, die liefert
das Branding bzw. Vaultwarden selbst). Nach einem Update von Vaultwarden
neu erzeugen; das Skript bricht ab, wenn ein englischer Satz übrig bleibt.

Aufruf: tools/vaultwarden-mail-de.py <vaultwarden-quellen> <ausgabe>
Anrede: Sie (wie die Mails von Authelia in havora-identity).
"""
import re
import sys
from pathlib import Path

# (englisch, deutsch); Leerraum im Englischen passt auf beliebigen Leerraum
# samt Zeilenumbruch. Längere Sätze zuerst, sonst greifen Teilstücke.
PHRASES = [
    # Betreffzeilen
    ("Admin account recovery from {{org_name}} organization", "Kontowiederherstellung durch die Organisation {{org_name}}"),
    ("Your Email Change", "Änderung Ihrer E-Mail-Adresse"),
    ("Delete Your Account", "Konto löschen"),
    ("Emergency access contact {{{grantee_email}}} accepted", "Notfallkontakt {{{grantee_email}}} hat angenommen"),
    ("Emergency access contact for {{{grantor_name}}} confirmed", "Notfallkontakt für {{{grantor_name}}} bestätigt"),
    ("Emergency access request for {{{grantor_name}}} approved", "Notfallzugriff auf {{{grantor_name}}} genehmigt"),
    ("Emergency access request by {{{grantee_name}}} initiated", "{{{grantee_name}}} beantragt Notfallzugriff"),
    ("Emergency access request to {{{grantor_name}}} rejected", "Notfallzugriff auf {{{grantor_name}}} abgelehnt"),
    ("Emergency access request by {{{grantee_name}}} is pending", "Notfallzugriff durch {{{grantee_name}}} steht aus"),
    ("Emergency access request by {{{grantee_name}}} granted", "Notfallzugriff für {{{grantee_name}}} gewährt"),
    ("Incomplete Two-Step Login From {{{device_name}}}", "Unvollständige Anmeldung in zwei Schritten von {{{device_name}}}"),
    ("Invitation to {{{org_name}}} accepted", "Einladung zu {{{org_name}}} angenommen"),
    ("Invitation to {{{org_name}}} confirmed", "Einladung zu {{{org_name}}} bestätigt"),
    ("New Device Logged In From {{{device_name}}}", "Neue Anmeldung von {{{device_name}}}"),
    ("Your Vaultwarden Verification Code", "Ihr Bestätigungscode für den Passwortsafe"),
    ("Sorry, you have no password hint...", "Kein Hinweis zum Master-Passwort hinterlegt"),
    ("Your master password hint", "Hinweis zu Ihrem Master-Passwort"),
    ("Two-Step Login Recovered From {{ip}}", "Anmeldung in zwei Schritten zurückgesetzt von {{ip}}"),
    ("Verify Your Email", "E-Mail-Adresse bestätigen"),
    ("Your access to {{{org_name}}} has been revoked.", "Ihr Zugang zu {{{org_name}}} wurde entzogen"),
    ("Your access to {{{org_name}}} has been revoked", "Ihr Zugang zu {{{org_name}}} wurde entzogen"),
    ("Emergency access for {{{grantor_name}}}", "Notfallzugriff für {{{grantor_name}}}"),
    ("Join {{{org_name}}}", "Einladung zu {{{org_name}}}"),
    ("Vaultwarden SMTP Test", "Passwortsafe: Testmail (SMTP)"),
    ("Your Email Changed", "Ihre E-Mail-Adresse wurde geändert"),
    ("Vaultwarden Login Verification Code", "Ihr Anmeldecode für den Passwortsafe"),
    # admin_account_recovery
    ("The master password for", "Das Master-Passwort für"),
    ("has been changed.", "wurde geändert."),
    ("Your two-step verification providers have been reset.", "Ihre Verfahren für die Anmeldung in zwei Schritten wurden zurückgesetzt."),
    ("Email two factor has been activated as a fallback.", "Als Ersatz ist der zweite Faktor per E-Mail aktiv."),
    ("If you did not initiate this request, please reach out to your administrator immediately.",
     "Wenn Sie das nicht veranlasst haben, wenden Sie sich bitte sofort an Ihren Administrator."),
    # change_email*
    ("A user ({{ acting_address }}) recently tried to change their account to use this email address ({{ existing_address }}). An account already exists with this email ({{ existing_address }}).",
     "Jemand ({{ acting_address }}) hat versucht, sein Konto auf diese E-Mail-Adresse ({{ existing_address }}) umzustellen. Mit dieser Adresse ({{ existing_address }}) gibt es bereits ein Konto."),
    ("A user ({{ acting_address }}) recently tried to change their account to use this email address ({{ existing_address }}). You already have been invited to join Vaultwarden using this address.",
     "Jemand ({{ acting_address }}) hat versucht, sein Konto auf diese E-Mail-Adresse ({{ existing_address }}) umzustellen. Mit dieser Adresse wurden Sie bereits zum Passwortsafe eingeladen."),
    ("To change your email address you first would have to delete the account associated with this email address ({{ existing_address }}):",
     "Um Ihre E-Mail-Adresse zu ändern, müssten Sie zuerst das Konto mit dieser Adresse ({{ existing_address }}) löschen:"),
    ("Request account deletion", "Löschen des Kontos anfordern"),
    ("Once that is done you can change the email address of your existing account to this address. Any invitation would have to be redone.",
     "Danach können Sie die E-Mail-Adresse Ihres bestehenden Kontos auf diese Adresse ändern. Einladungen müssten dann erneut verschickt werden."),
    ("If you did not try to change an email address, contact your administrator.",
     "Wenn Sie keine E-Mail-Adresse ändern wollten, wenden Sie sich an Ihren Administrator."),
    ("To finalize changing your email address enter the following code in web vault:",
     "Um die Änderung Ihrer E-Mail-Adresse abzuschließen, geben Sie im Passwortsafe diesen Code ein:"),
    ("If you did not try to change your email address, contact your administrator.",
     "Wenn Sie Ihre E-Mail-Adresse nicht ändern wollten, wenden Sie sich an Ihren Administrator."),
    # delete_account
    ("Click the link below to delete your account.", "Mit dem folgenden Link löschen Sie Ihr Konto."),
    ("If you did not request this email to delete your account, you can safely ignore this email.",
     "Wenn Sie das Löschen Ihres Kontos nicht angefordert haben, können Sie diese Mail ignorieren."),
    # Notfallzugriff
    ("This email is to notify you that {{grantee_email}} has accepted your invitation to become an emergency access contact.",
     "{{grantee_email}} hat Ihre Einladung als Notfallkontakt angenommen."),
    ("To confirm this user, log into the", "Um den Kontakt zu bestätigen, melden Sie sich im"),
    (", go to settings and confirm the user.", " an und bestätigen ihn in den Einstellungen."),
    ("If you do not wish to confirm this user, you can also remove them on the same page.",
     "Wenn Sie ihn nicht bestätigen wollen, können Sie ihn dort auch entfernen."),
    ("This email is to notify you that you have been confirmed as an emergency access contact for",
     "Sie wurden als Notfallkontakt bestätigt für"),
    ("You can now initiate emergency access requests from the", "Sie können jetzt Notfallzugriff beantragen, im"),
    ("has approved your emergency access request. You may now login on the",
     "hat Ihren Antrag auf Notfallzugriff genehmigt. Sie können sich jetzt im"),
    ("and access their account.", "anmelden und auf das Konto zugreifen."),
    ("has initiated an emergency access request to", "hat Notfallzugriff beantragt, um"),
    ("has a pending emergency access request to", "hat einen offenen Antrag auf Notfallzugriff, um"),
    ("has been granted emergency access to", "hat jetzt Notfallzugriff, um"),
    ("You may login on the", "Sie können sich im"),
    ("and manually approve or reject this request.", "anmelden und den Antrag genehmigen oder ablehnen."),
    ("and manually revoke this request.", "anmelden und den Zugriff widerrufen."),
    ("If you do nothing, the request will automatically be approved after", "Wenn Sie nichts tun, wird der Antrag automatisch genehmigt nach"),
    ("day(s).", "Tag(en)."),
    ("has rejected your emergency access request.", "hat Ihren Antrag auf Notfallzugriff abgelehnt."),
    ("You have been invited to become an emergency contact for", "Sie wurden eingeladen, Notfallkontakt zu werden für"),
    ("To accept this invite, click the following link:", "Zum Annehmen folgen Sie diesem Link:"),
    ("Become emergency contact", "Notfallkontakt werden"),
    ("If you do not wish to become an emergency contact for {{grantor_name}}, you can safely ignore this email.",
     "Wenn Sie kein Notfallkontakt für {{grantor_name}} werden wollen, können Sie diese Mail ignorieren."),
    # Anmeldung
    ("Someone attempted to log into your account with the correct master password, but did not provide the correct token or action required to complete the two-step login process within {{time_limit}} minutes of the initial login attempt.",
     "Jemand hat sich mit dem richtigen Master-Passwort an Ihrem Konto angemeldet, den zweiten Schritt der Anmeldung aber nicht innerhalb von {{time_limit}} Minuten abgeschlossen."),
    ("If this was not you or someone you authorized, then you should change your master password as soon as possible, as it is likely to be compromised.",
     "Waren das weder Sie noch jemand, den Sie beauftragt haben, ändern Sie bitte so bald wie möglich Ihr Master-Passwort: Es ist dann vermutlich bekannt geworden."),
    ("Your account was just logged into from a new device.", "An Ihrem Konto hat sich gerade ein neues Gerät angemeldet."),
    ("You can deauthorize all devices that have access to your account from the",
     "Alle Geräte mit Zugriff auf Ihr Konto melden Sie im"),
    ("under Settings > My Account > Deauthorize Sessions.", "unter Einstellungen > Mein Konto ab."),
    ("Two-step login on your account has been disabled by using the account's recovery code.",
     "Die Anmeldung in zwei Schritten wurde für Ihr Konto mit dem Wiederherstellungscode abgeschaltet."),
    ("If you did not perform this action, you should immediately take steps to secure your account.",
     "Wenn Sie das nicht waren, sichern Sie Ihr Konto bitte sofort ab."),
    ("Your two-step verification code is:", "Ihr Code für die Anmeldung in zwei Schritten:"),
    ("Use this code to complete logging in with Vaultwarden.", "Mit diesem Code schließen Sie die Anmeldung am Passwortsafe ab."),
    ("Your email verification code is:", "Ihr Bestätigungscode:"),
    ("Use this code to complete the protected action in Vaultwarden.", "Mit diesem Code bestätigen Sie die geschützte Aktion im Passwortsafe."),
    # Organisationen
    ("This email is to notify you that {{email}} has accepted your invitation to join",
     "{{email}} hat Ihre Einladung angenommen in die Organisation"),
    ('Please <a href="{{url}}/">log in</a>', 'Bitte <a href="{{url}}/">melden Sie sich</a>'),
    ("Please log in via {{url}} to the vaultwarden server and confirm them from the organization management page.",
     "Bitte melden Sie sich unter {{url}} am Passwortsafe an und bestätigen Sie den Nutzer in der Verwaltung der Organisation."),
    ("to the vaultwarden server and confirm them from the organization management page.",
     "am Passwortsafe an und bestätigen Sie den Nutzer in der Verwaltung der Organisation."),
    ("If you do not wish to confirm this user, you can also remove them from the organization on the same page.",
     "Wenn Sie ihn nicht bestätigen wollen, können Sie ihn dort auch aus der Organisation entfernen."),
    ("This email is to notify you that you have been confirmed as a user of", "Sie wurden als Mitglied bestätigt in"),
    ("Any collections and logins being shared with you by this organization will now appear in your Vaultwarden vault at {{url}}.",
     "Sammlungen und Zugangsdaten, die diese Organisation mit Ihnen teilt, erscheinen jetzt in Ihrem Passwortsafe unter {{url}}."),
    ("Any collections and logins being shared with you by this organization will now appear in your Vaultwarden vault.",
     "Sammlungen und Zugangsdaten, die diese Organisation mit Ihnen teilt, erscheinen jetzt in Ihrem Passwortsafe."),
    ("You have been invited to join the", "Sie wurden eingeladen in die Organisation"),
    ("Join Organization Now", "Jetzt beitreten"),
    ("Click here to join:", "Hier beitreten:"),
    ("If you do not wish to join this organization, you can safely ignore this email.",
     "Wenn Sie nicht beitreten wollen, können Sie diese Mail ignorieren."),
    ("Your user account has been removed from the", "Ihr Konto wurde aus der Organisation"),
    ("organization because you do not have two-step login configured.",
     "entfernt, weil Sie keine Anmeldung in zwei Schritten eingerichtet haben."),
    ("Before you can re-join this organization you need to set up two-step login on your user account.",
     "Bevor Sie wieder beitreten können, richten Sie bitte die Anmeldung in zwei Schritten ein."),
    ("You can enable two-step login in your account settings.", "Das geht in den Einstellungen Ihres Kontos."),
    # Master-Passwort-Hinweis
    ("You (or someone) recently requested your master password hint. Unfortunately, your account does not have a master password hint.",
     "Sie (oder jemand anderes) haben den Hinweis zu Ihrem Master-Passwort angefordert. Für Ihr Konto ist leider kein Hinweis hinterlegt."),
    ("You (or someone) recently requested your master password hint.",
     "Sie (oder jemand anderes) haben den Hinweis zu Ihrem Master-Passwort angefordert."),
    ("If you cannot remember your master password, there is no way to recover your data. The only option to gain access to your account again is to",
     "Wenn Sie Ihr Master-Passwort vergessen haben, lassen sich Ihre Daten nicht wiederherstellen. Wieder Zugang bekommen Sie nur, wenn Sie"),
    ("delete the account", "das Konto löschen"),
    ("so that you can register again and start over. All data associated with your account will be deleted.",
     "und neu beginnen. Dabei werden alle Daten Ihres Kontos gelöscht."),
    ("If you did not request your master password hint you can safely ignore this email.",
     "Wenn Sie den Hinweis nicht angefordert haben, können Sie diese Mail ignorieren."),
    ("Your hint is:", "Ihr Hinweis:"),
    ("Log in to the web vault:", "Zum Passwortsafe:"),
    ("Log in:", "Anmelden:"),
    # Bestätigen, Willkommen
    ("Verify this email address to finish creating your account by clicking the link below.",
     "Bitte bestätigen Sie mit dem folgenden Link diese E-Mail-Adresse, um Ihr Konto fertig anzulegen."),
    ("Verify this email address for your account by clicking the link below.",
     "Bitte bestätigen Sie mit dem folgenden Link diese E-Mail-Adresse für Ihr Konto."),
    ("Verify Email Address Now:", "E-Mail-Adresse jetzt bestätigen:"),
    ("Verify Email Address Now", "E-Mail-Adresse jetzt bestätigen"),
    ("If you did not request to verify your account, you can safely ignore this email.",
     "Wenn Sie das nicht angefordert haben, können Sie diese Mail ignorieren."),
    ("Thank you for creating an account at", "Danke, dass Sie ein Konto angelegt haben unter"),
    ("You may now log in with your new account.", "Sie können sich jetzt mit Ihrem neuen Konto anmelden."),
    ("Before you can login with your new account, you must verify this email address by clicking the link below.",
     "Bevor Sie sich anmelden können, bestätigen Sie bitte diese E-Mail-Adresse mit dem folgenden Link."),
    ("If you did not request to create an account, you can safely ignore this email.",
     "Wenn Sie kein Konto angelegt haben, können Sie diese Mail ignorieren."),
    ("Welcome", "Willkommen"),
    # SMTP, SSO
    ("This is a test email to verify the SMTP configuration for", "Dies ist eine Testmail für die SMTP-Einstellungen von"),
    ("When you can read this email it is probably configured correctly.", "Wenn Sie diese Mail lesen können, ist der Versand richtig eingerichtet."),
    ("Your email was changed in your SSO Provider. Please update your email in", "Ihre E-Mail-Adresse wurde bei der Anmeldung (SSO) geändert. Bitte passen Sie sie auch an in den"),
    ("Account Settings", "Kontoeinstellungen"),
    # Wiederkehrende Stücke
    ("Delete Your Account:", "Konto löschen:"),
    ("Request account deletion:", "Löschen des Kontos anfordern:"),
    ("web vault", "Passwortsafe"),
    ("Web Vault", "Passwortsafe"),
    ("log in", "melden Sie sich"),
    ("Log in", "Anmelden"),
    ("Date:", "Datum:"),
    ("Date</b>:", "Datum</b>:"),
    ("IP Address:", "IP-Adresse:"),
    ("Device Name:", "Gerät:"),
    ("Device Type:", "Gerätetyp:"),
]

# Sätze, in denen sich die Wortstellung ändert: (Muster, Ersatz); X steht
# für ein Stück mit Handlebars bzw. HTML (z. B. <b>{{org_name}}</b>), das
# übernommen wird. Laufen vor PHRASES.
X = r"((?:<b[^>]*>)?\*?\{\{[a-z_]+\}\}\*?(?:</b>)?)"
REORDER = [
    (r"The master password for\s+" + X + r"\s+has been changed\.", r"Das Master-Passwort für \1 wurde geändert."),
    (r"has initiated an emergency access request to\s+" + X + r"\s+your account\.",
     r"hat Notfallzugriff auf Ihr Konto beantragt (Art: \1)."),
    (r"has a pending emergency access request to\s+" + X + r"\s+your account\.",
     r"hat einen offenen Antrag auf Notfallzugriff auf Ihr Konto (Art: \1)."),
    (r"has been granted emergency access to\s+" + X + r"\s+your account\.",
     r"hat jetzt Notfallzugriff auf Ihr Konto (Art: \1)."),
    (r"If you do nothing, the request will automatically be approved after\s+" + X + r"\s+day\(s\)\.",
     r"Wenn Sie nichts tun, wird der Antrag nach \1 Tag(en) automatisch genehmigt."),
    (r"This email is to notify you that \{\{email\}\} has accepted your invitation to join\s+" + X + r"\.",
     r"{{email}} hat Ihre Einladung in die Organisation \1 angenommen."),
    (r"This email is to notify you that you have been confirmed as a user of\s+" + X + r"\.",
     r"Sie wurden als Mitglied von \1 bestätigt."),
    (r"This email is to notify you that you have been confirmed as an emergency access contact for\s+" + X + r"\.",
     r"Sie wurden als Notfallkontakt für \1 bestätigt."),
    (r"You have been invited to become an emergency contact for\s+" + X + r"\.",
     r"Sie wurden eingeladen, Notfallkontakt für \1 zu werden."),
    (r"You have been invited to join the\s+" + X + r"\s+organization\.", r"Sie wurden in die Organisation \1 eingeladen."),
    (r"Your user account has been removed from the\s+" + X + r"\s+organization because you do not have two-step login configured\.",
     r"Ihr Konto wurde aus der Organisation \1 entfernt, weil Sie keine Anmeldung in zwei Schritten eingerichtet haben."),
    (r"Your access to the\s+" + X + r"\s+organization has been revoked because you are a part of another organization\."
     r"\s+The \{\{org_name\}\} organization has enabled a policy that prevents users from being a part of multiple"
     r"\s+organizations\.\s+Before your access can be restored you need to leave all other organizations or join with a"
     r"\s+different account\.",
     r"Ihr Zugang zur Organisation \1 wurde entzogen, weil Sie Mitglied einer anderen Organisation sind."
     r" {{org_name}} erlaubt keine Mitgliedschaft in mehreren Organisationen. Um den Zugang wiederzubekommen,"
     r" verlassen Sie alle anderen Organisationen oder treten Sie mit einem anderen Konto bei."),
    (r"Thank you for creating an account at\s+(.*?\{\{url\}\}(?:</a>)?)\.", r"Danke, dass Sie unter \1 ein Konto angelegt haben."),
    (r"You can now initiate emergency access requests from the\s+(.*?)\.(\s)",
     r"Sie können jetzt im \1 Notfallzugriff beantragen.\2"),
    (r"To confirm this user, log into the\s+(.*?), go to settings and confirm the user\.",
     r"Um den Kontakt zu bestätigen, melden Sie sich im \1 an und bestätigen ihn in den Einstellungen."),
]

# Wörter, die in deutschen Vorlagen nicht mehr vorkommen dürfen (nach
# Entfernen von Handlebars, HTML und Adressen)
ENGLISH = re.compile(r"\b(the|your|you|has|have|been|account|email|please|click|this|will|with|login|request)\b", re.I)


def translate(text):
    for pattern, repl in REORDER:
        text = re.sub(pattern.replace("\\s+", r"\s+"), repl, text, flags=re.S)
    for en, de in sorted(PHRASES, key=lambda p: -len(p[0])):
        pattern = r"\s+".join(re.escape(w) for w in en.split())
        text = re.sub(pattern, lambda _m, de=de: de, text)
    return text


def leftovers(text):
    plain = re.sub(r"https?://\S+|\S*/#/\S*", " ", text)
    plain = re.sub(r"\{\{\{?[^}]*\}?\}\}", " ", plain)
    plain = re.sub(r"<!--.*?-->", " ", plain, flags=re.S)
    plain = re.sub(r"<[^>]*>", " ", plain)
    return sorted(set(m.group(0).lower() for m in ENGLISH.finditer(plain)))


def main(src, out):
    src = Path(src) / "src" / "static" / "templates" / "email"
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    bad = {}
    for path in sorted(src.glob("*.hbs")):
        if path.name.startswith("email_"):
            continue  # Kopf und Fuß: Branding (templates/branding) bzw. Vaultwarden
        text = translate(path.read_text())
        rest = leftovers(text)
        if rest:
            bad[path.name] = rest
        (out / path.name).write_text(text)
    for name, rest in bad.items():
        print(f"{name}: noch englisch: {', '.join(rest)}", file=sys.stderr)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:3]))
