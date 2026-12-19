// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

//! The client's own words, in the languages of the website (English,
//! French, German, Italian, Spanish, European Portuguese), after the
//! system's language; English otherwise.

use std::sync::OnceLock;

/// The languages, in the order of the columns of [`WORDS`].
pub const LANGS: [&str; 6] = ["en", "fr", "de", "it", "es", "pt"];

/// The language of a locale such as fr-CH or pt_BR: its column in WORDS.
pub fn lang_of(locale: &str) -> usize {
    let l = locale.to_ascii_lowercase();
    LANGS.iter().position(|x| l.starts_with(x)).unwrap_or(0)
}

fn lang() -> usize {
    static L: OnceLock<usize> = OnceLock::new();
    *L.get_or_init(|| sys_locale::get_locale().map_or(0, |l| lang_of(&l)))
}

type Row = (&'static str, [&'static str; 6]);

const WORDS: &[Row] = &[
    ("menu.app", ["BastionOS", "BastionOS", "BastionOS", "BastionOS", "BastionOS", "BastionOS"]),
    ("menu.settings", ["Settings…", "Réglages…", "Einstellungen…", "Impostazioni…", "Ajustes…", "Definições…"]),
    ("menu.reload", ["Reload", "Recharger", "Neu laden", "Ricarica", "Recargar", "Recarregar"]),
    ("menu.bastions", ["Bastions", "Bastions", "Bastions", "Bastion", "Bastiones", "Bastiões"]),
    ("menu.edit", ["Edit", "Édition", "Bearbeiten", "Modifica", "Edición", "Editar"]),
    ("menu.quit", ["Quit", "Quitter", "Beenden", "Esci", "Salir", "Sair"]),
    ("settings.title", ["BastionOS settings", "Réglages de BastionOS", "BastionOS-Einstellungen", "Impostazioni di BastionOS", "Ajustes de BastionOS", "Definições do BastionOS"]),
    ("confirm.title", ["Open an access", "Ouvrir un accès", "Zugang öffnen", "Aprire un accesso", "Abrir un acceso", "Abrir um acesso"]),
    (
        "confirm.text",
        [
            "A link asks to open {0}@{1}, as {2} on the bastion {3}, with {4}.\n\nGo on only if you just asked for it.",
            "Un lien demande d'ouvrir {0}@{1}, en tant que {2} sur le bastion {3}, avec {4}.\n\nNe continuez que si vous venez de le demander.",
            "Ein Link möchte {0}@{1} als {2} auf dem Bastion {3} mit {4} öffnen.\n\nFahren Sie nur fort, wenn Sie dies gerade selbst angefordert haben.",
            "Un link chiede di aprire {0}@{1}, come {2} sul bastion {3}, con {4}.\n\nProsegua solo se lo ha appena richiesto Lei.",
            "Un enlace pide abrir {0}@{1}, como {2} en el bastión {3}, con {4}.\n\nContinúe solo si acaba de solicitarlo.",
            "Uma ligação pede para abrir {0}@{1}, como {2} no bastião {3}, com {4}.\n\nContinue apenas se acabou de o pedir.",
        ],
    ),
    ("confirm.open", ["Open", "Ouvrir", "Öffnen", "Apri", "Abrir", "Abrir"]),
    ("confirm.cancel", ["Cancel", "Annuler", "Abbrechen", "Annulla", "Cancelar", "Cancelar"]),
    ("error.title", ["BastionOS", "BastionOS", "BastionOS", "BastionOS", "BastionOS", "BastionOS"]),
    (
        "error.malformed",
        [
            "This link is not a BastionOS launch link.",
            "Ce lien n'est pas un lien d'ouverture de BastionOS.",
            "Dieser Link ist kein Startlink von BastionOS.",
            "Questo link non è un link di apertura di BastionOS.",
            "Este enlace no es un enlace de apertura de BastionOS.",
            "Esta ligação não é uma ligação de abertura do BastionOS.",
        ],
    ),
    (
        "error.unknown",
        [
            "The bastion {0} is not in the client's settings. Add it in Settings if it is yours, then open the access again from the console.",
            "Le bastion {0} n'est pas dans les réglages du client. Ajoutez-le dans Réglages s'il est bien le vôtre, puis rouvrez l'accès depuis la console.",
            "Der Bastion {0} ist nicht in den Einstellungen des Clients. Fügen Sie ihn unter Einstellungen hinzu, wenn es Ihrer ist, und öffnen Sie den Zugang dann erneut aus der Konsole.",
            "Il bastion {0} non è nelle impostazioni del client. Lo aggiunga in Impostazioni se è il Suo, poi riapra l'accesso dalla console.",
            "El bastión {0} no está en los ajustes del cliente. Añádalo en Ajustes si es el suyo y vuelva a abrir el acceso desde la consola.",
            "O bastião {0} não está nas definições do cliente. Adicione-o em Definições se for o seu e volte a abrir o acesso a partir da consola.",
        ],
    ),
    (
        "error.expired",
        [
            "The link expired or was already used, or your console session ended. Open the access again from the console.",
            "Le lien a expiré ou a déjà servi, ou votre session de la console est terminée. Rouvrez l'accès depuis la console.",
            "Der Link ist abgelaufen oder wurde bereits verwendet, oder Ihre Konsolensitzung ist beendet. Öffnen Sie den Zugang erneut aus der Konsole.",
            "Il link è scaduto o è già stato usato, oppure la Sua sessione della console è terminata. Riapra l'accesso dalla console.",
            "El enlace ha caducado o ya se ha usado, o su sesión de la consola ha terminado. Vuelva a abrir el acceso desde la consola.",
            "A ligação expirou ou já foi usada, ou a sua sessão da consola terminou. Volte a abrir o acesso a partir da consola.",
        ],
    ),
    (
        "error.denied",
        [
            "The bastion refuses this access: {0}",
            "Le bastion refuse cet accès : {0}",
            "Der Bastion verweigert diesen Zugang: {0}",
            "Il bastion rifiuta questo accesso: {0}",
            "El bastión rechaza este acceso: {0}",
            "O bastião recusa este acesso: {0}",
        ],
    ),
    (
        "error.unreachable",
        [
            "The bastion does not answer: {0}",
            "Le bastion ne répond pas : {0}",
            "Der Bastion antwortet nicht: {0}",
            "Il bastion non risponde: {0}",
            "El bastión no responde: {0}",
            "O bastião não responde: {0}",
        ],
    ),
    (
        "error.invalid",
        [
            "The bastion answered a refused value ({0}): nothing was opened.",
            "Le bastion a répondu une valeur refusée ({0}) : rien n'a été ouvert.",
            "Der Bastion hat einen abgelehnten Wert geliefert ({0}): Es wurde nichts geöffnet.",
            "Il bastion ha risposto con un valore rifiutato ({0}): non è stato aperto nulla.",
            "El bastión ha respondido con un valor rechazado ({0}): no se ha abierto nada.",
            "O bastião respondeu com um valor recusado ({0}): nada foi aberto.",
        ],
    ),
    (
        "error.unsupported",
        [
            "The chosen program does not open {0}. Choose another one in Settings.",
            "Le logiciel choisi n'ouvre pas {0}. Choisissez-en un autre dans Réglages.",
            "Das gewählte Programm öffnet {0} nicht. Wählen Sie unter Einstellungen ein anderes.",
            "Il programma scelto non apre {0}. Ne scelga un altro in Impostazioni.",
            "El programa elegido no abre {0}. Elija otro en Ajustes.",
            "O programa escolhido não abre {0}. Escolha outro em Definições.",
        ],
    ),
    (
        "error.noprogram",
        [
            "Give the program to run in Settings.",
            "Indiquez le programme à lancer dans Réglages.",
            "Geben Sie unter Einstellungen das zu startende Programm an.",
            "Indichi il programma da avviare in Impostazioni.",
            "Indique el programa que se debe iniciar en Ajustes.",
            "Indique o programa a iniciar em Definições.",
        ],
    ),
    (
        "error.start",
        [
            "Could not start {0}: {1}",
            "Impossible de lancer {0} : {1}",
            "{0} konnte nicht gestartet werden: {1}",
            "Impossibile avviare {0}: {1}",
            "No se ha podido iniciar {0}: {1}",
            "Não foi possível iniciar {0}: {1}",
        ],
    ),
];

/// The text of key in language l (a column of WORDS), with {0}, {1}…
/// replaced by args; the key itself when unknown.
pub fn text(l: usize, key: &str, args: &[&str]) -> String {
    let mut s = WORDS
        .iter()
        .find(|(k, _)| *k == key)
        .map_or(key, |(_, w)| w[l.min(LANGS.len() - 1)])
        .to_string();
    for (i, a) in args.iter().enumerate() {
        s = s.replace(&format!("{{{i}}}"), a);
    }
    s
}

/// The text of key in the system's language.
pub fn t(key: &str, args: &[&str]) -> String {
    text(lang(), key, args)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn languages() {
        assert_eq!(lang_of("fr-CH"), 1);
        assert_eq!(lang_of("de_DE.UTF-8"), 2);
        assert_eq!(lang_of("pt-BR"), 5);
        assert_eq!(lang_of("ja-JP"), 0);
        assert_eq!(text(2, "confirm.open", &[]), "Öffnen");
        assert_eq!(text(4, "error.denied", &["x"]), "El bastión rechaza este acceso: x");
    }

    #[test]
    fn every_text_keeps_its_placeholders() {
        for (k, w) in WORDS {
            let count = |s: &str| (0..5).filter(|i| s.contains(&format!("{{{i}}}"))).count();
            for s in w {
                assert!(!s.is_empty(), "{k}");
                assert_eq!(count(s), count(w[0]), "{k}: {s}");
            }
        }
    }
}
