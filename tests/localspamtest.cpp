// SPDX-License-Identifier: LGPL-3.0-or-later
#include "localspam.h"

#include <QCoreApplication>
#include <QDir>
#include <QEventLoop>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSettings>
#include <QTemporaryDir>
#include <QTimer>
#include <cmath>
#include <cstdlib>

namespace {
void require(bool ok, const char *why)
{
    if (!ok) qFatal("localspamtest: %s", why);
}
void script(const QString &path, const QByteArray &body)
{
    QFile f(path);
    require(f.open(QIODevice::WriteOnly), "create fake executable");
    require(f.write(body) == body.size(), "write fake executable");
    f.close();
    require(f.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner), "chmod fake executable");
}
LocalSpam::Result run(LocalSpam &spam, const QString &key, const LocalSpam::Config &c,
                      LocalSpam::Action a, const QByteArray &raw, QVariantMap diagnostics = {})
{
    QEventLoop loop;
    bool finished = false;
    LocalSpam::Result result;
    spam.submit(key, c, a, raw, [&](const LocalSpam::Result &r) {
        result = r;
        finished = true;
        loop.quit();
    }, diagnostics);
    if (!finished) {
        QTimer::singleShot(70000, &loop, &QEventLoop::quit);
        loop.exec();
    }
    require(finished, "async callback deadline");
    return result;
}

// Exercise the installed programs with an isolated, temporary account. This
// is opt-in because normal CI must not depend on either external package.
int realEngines()
{
    using A = LocalSpam::Action;
    using V = LocalSpam::Verdict;
    require(LocalSpam::available("spamassassin") && LocalSpam::available("bogofilter"),
            "install spamassassin (including sa-learn) and bogofilter first");
    const QString key = "synthetic-real-engine-test@example.invalid";
    LocalSpam spam;
    LocalSpam::Config c;
    c.enabled = true;
    c.engines = {QStringLiteral("spamassassin"), QStringLiteral("bogofilter")};
    c.folder = "Spam";
    c.combination = "any";
    require(LocalSpam::saveConfig(key, c), "temporary real-engine config");
    const QByteArray gtube = "From: test@example.invalid\nTo: test@example.invalid\n"
        "Subject: Synthetic GTUBE integration check\nMessage-ID: <gtube@example.invalid>\n"
        "MIME-Version: 1.0\nContent-Type: text/plain; charset=us-ascii\n\n"
        "XJS*C4JDBQADN1.NSBN3*2IDNEN*GTUBE-STANDARD-ANTI-UBE-TEST-EMAIL*C.34X\n";
    auto r = run(spam, key, c, A::Scan, gtube);
    qInfo("Real-engine Any/GTUBE: %s", qPrintable(r.detail));
    require(r.verdict == V::Spam && r.results.value("spamassassin").toMap().value("score").toDouble() >= 5.0
        && r.results.value("bogofilter").toMap().value("verdict").toString() == "unsure",
        "real SpamAssassin catches GTUBE even with a fresh Bogofilter");
    c.combination = "all";
    require(LocalSpam::saveConfig(key, c), "temporary unanimous policy");
    require(run(spam,key,c,A::Scan,gtube).verdict == V::Unsure, "untrained bogo cannot supply a positive vote");
    const QByteArray ham = "From: test@example.invalid\nTo: test@example.invalid\n"
        "Subject: Synthetic appointment\nMessage-ID: <ham@example.invalid>\n\n"
        "Meeting schedule project review appointment calendar team agenda.\n";
    const QByteArray junk = "From: test@example.invalid\nTo: test@example.invalid\n"
        "Subject: Synthetic unwanted advertisement\nMessage-ID: <spam@example.invalid>\n\n"
        "Prize winner lottery marketing promotion jackpot offer.\n";
    r = run(spam,key,c,A::Ham,ham);
    qInfo("Real-engine ham training: %s", qPrintable(r.detail));
    require(r.verdict == V::Learned, "both real engines learn synthetic ham");
    r = run(spam,key,c,A::Spam,junk);
    qInfo("Real-engine spam training: %s", qPrintable(r.detail));
    require(r.verdict == V::Learned, "both real engines learn synthetic spam");
    r = run(spam,key,c,A::Scan,gtube);
    qInfo("Real-engine classification after training: %s", qPrintable(r.detail));
    require(r.verdict != V::Error && r.results.value("bogofilter").toMap().contains("score"),
        "trained real Bogofilter produces a parseable score");
    qInfo("localspamtest: real-engine integration checks passed; no production mail or database used");
    return 0;
}

void mockWordlist(const QString &account)
{
    const QString dir = LocalSpam::directory(account, "bogofilter");
    require(QDir().mkpath(dir), "mock wordlist directory");
    QFile wordlist(dir + "/wordlist.db");
    require(wordlist.open(QIODevice::WriteOnly), "mock wordlist file");
}
}

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    QTemporaryDir tmp;
    require(tmp.isValid(), "temporary dir");
    qputenv("XDG_DATA_HOME", tmp.path().toUtf8());
    if (app.arguments().contains(QStringLiteral("--real-engines"))) return realEngines();
    qputenv("PATH", tmp.path().toUtf8() + ':' + qgetenv("PATH"));
    script(tmp.path()+"/bogofilter", R"SH(#!/bin/sh
case "$*" in
  *-Ns|*-Sn|*-s|*-n) cat >/dev/null; : > wordlist.db; printf '%s\n' "$*" >> calls; exit 0;;
  *-T*) text=$(cat); [ -f wordlist.db ] || exit 3; case "$text" in *failure*|*bogoerror*) exit 3;; *disagree*) echo 'H 0.100000'; exit 1;; *uncertain*) echo 'U 0.500000'; exit 2;; *clean*) echo 'H 0.100000'; exit 1;; *) echo 'S 0.999900'; exit 0;; esac;;
esac
exit 3
)SH");
    script(tmp.path()+"/spamassassin", R"SH(#!/bin/sh
nonce=''
for arg in "$@"; do
  case "$arg" in 'add_header all Mailove-Result '*) set -- $arg; nonce="$4";; esac
done
text=$(cat)
case "$text" in *failure*) exit 3;; *spoof*) printf 'X-Spam-Mailove-Result: fake Yes 99\n\n'; exit 0;; esac
case "$text" in *clean*) printf 'X-Spam-Mailove-Result: %s No -1.0\n\n' "$nonce";; *) printf 'X-Spam-Mailove-Result: %s Yes 9.0\n\n' "$nonce";; esac
exit 0
)SH");
    script(tmp.path()+"/sa-learn", R"SH(#!/bin/sh
cat >/dev/null
printf '%s\n' "$*" >> calls
printf 'Learned tokens from 1 message(s) (1 message(s) examined)\n'
exit 0
)SH");
    LocalSpam spam;
    using A = LocalSpam::Action;
    using V = LocalSpam::Verdict;
    const QString a = "first@example.org", b = "second@example.org";
    LocalSpam::Config c;
    require(!LocalSpam::config(a).enabled && c.retention == 0, "default is opt-in and no retention");
    c.enabled = true; c.engines = {QStringLiteral("bogofilter")}; c.folder = "Spam A";
    require(LocalSpam::saveConfig(a, c), "save first config");
    auto second = c; second.folder = "Junk B"; second.intensities["bogofilter"] = 75;
    require(LocalSpam::saveConfig(b, second), "save second config");
    require(LocalSpam::config(a) == c && LocalSpam::config(b) == second, "per-account config");
    require(LocalSpam::directory(a, c.engines.first()) != LocalSpam::directory(b, c.engines.first()), "per-account directories");
    require(LocalSpam::available("bogofilter") && LocalSpam::available("spamassassin"), "detect optional programs");
    // These mock classifiers stand in for existing trained databases. The
    // real cold-start path gets separate tests below with an empty directory.
    mockWordlist(a);
    mockWordlist(b);
    const QByteArray raw = "Subject: sample\r\n\r\nHello\r\n";
    require(LocalSpam::fingerprint(raw) == LocalSpam::fingerprint("Subject: sample\n\nHello\n"), "line endings normalize");
    require(run(spam,a,c,A::Scan,raw).verdict == V::Spam, "bogo spam");
    require(run(spam,a,c,A::Scan,"Subject: clean\n\nclean").verdict == V::Ham, "bogo ham");
    require(run(spam,a,c,A::Scan,"Subject: uncertain\n\nuncertain").verdict == V::Unsure, "bogo unsure");
    require(run(spam,a,c,A::Scan,"Subject: failure\n\nfailure").verdict == V::Error, "bogo error is not spam");
    require(run(spam,a,c,A::Spam,raw).verdict == V::Learned, "learn spam");
    require(run(spam,a,c,A::Spam,raw).verdict == V::Learned, "duplicate is idempotent");
    require(run(spam,a,c,A::Ham,raw).verdict == V::Learned, "reverse to ham");
    require(run(spam,a,c,A::Scan,raw).verdict == V::Ham, "manual ham beats automatic spam");
    require(run(spam,b,second,A::Scan,raw).verdict == V::Spam, "first account learning cannot affect second");
    QFile log(LocalSpam::directory(a,c.engines.first())+"/calls");
    require(log.open(QIODevice::ReadOnly), "learning commands recorded");
    const auto calls=log.readAll();
    require(calls.count('\n') == 2 && calls.contains("-s\n") && calls.contains("-Sn\n"), "duplicate skip and reversal flags");
    const auto counts = LocalSpam::statistics(a,c.engines.first());
    require(counts.value("spam").toInt() == 0 && counts.value("ham").toInt() == 1, "training counts corrected");
    require(LocalSpam::statistics(b,second.engines.first()).value("ham").toInt() == 0, "separate counts");
    QSettings ledger(LocalSpam::directory(a,c.engines.first())+"/training.ini", QSettings::IniFormat);
    const QByteArray interrupted = "Subject: interrupted\n\nbody";
    ledger.setValue("learned/"+QString::fromLatin1(LocalSpam::fingerprint(interrupted)), -1); ledger.sync();
    require(run(spam,a,c,A::Ham,interrupted).verdict == V::Error, "ambiguous prior learning not replayed");
    c.engines={QStringLiteral("spamassassin")};
    require(LocalSpam::saveConfig(a,c), "switch backend");
    require(std::abs(LocalSpam::threshold(c,"spamassassin")-5.0) < .001, "SA default threshold");
    auto low=c; low.intensities["spamassassin"]=0; auto high=c; high.intensities["spamassassin"]=100;
    require(LocalSpam::threshold(low,"spamassassin")==10.0 && LocalSpam::threshold(high,"spamassassin")==1.0, "SA slider endpoints");
    require(run(spam,a,c,A::Scan,raw).verdict == V::Spam, "SA authentic result header");
    require(run(spam,a,c,A::Scan,"Subject: clean\n\nclean").verdict == V::Ham, "SA ham result");
    require(run(spam,a,c,A::Scan,"Subject: spoof\n\nspoof").verdict == V::Error, "SA forged result rejected");
    require(run(spam,a,c,A::Scan,"Subject: failure\n\nfailure").verdict == V::Error, "SA failed process rejected");
    require(run(spam,a,c,A::Spam,raw).verdict == V::Learned, "SA learn");
    require(run(spam,a,c,A::Ham,raw).verdict == V::Learned, "SA relearn");
    require(run(spam,a,c,A::Scan,raw).verdict == V::Ham, "SA manual decision");
    require(LocalSpam::statistics(a,"bogofilter").value("ham").toInt()==1, "separate backend ledger");
    // A v1 account keeps its selected engine, threshold and trained database.
    const QString legacy = "legacy@example.org";
    QDir().mkpath(LocalSpam::directory(legacy));
    {
        QSettings old(LocalSpam::directory(legacy)+"/settings.ini", QSettings::IniFormat);
        old.setValue("enabled", true);
        old.setValue("engine", "bogofilter");
        old.setValue("intensity", 72);
        old.setValue("folder", "Spam");
        old.sync();
    }
    const auto migrated = LocalSpam::config(legacy);
    require(migrated.enabled && migrated.engines == QStringList{QStringLiteral("bogofilter")}
        && migrated.intensities.value("bogofilter").toInt() == 72,
        "legacy single-engine settings migrate without changing threshold");
    c.engines = {QStringLiteral("spamassassin"), QStringLiteral("bogofilter")};
    c.intensities["spamassassin"] = 45;
    c.intensities["bogofilter"] = 65;
    c.combination = "any";
    require(LocalSpam::saveConfig(a,c) && LocalSpam::config(a)==c, "persist multiple engines and thresholds");
    const QString fresh = "fresh@example.org";
    require(LocalSpam::saveConfig(fresh, c), "new account with both engines");
    const QByteArray coldSample = "Subject: cold start\n\nsynthetic spam";
    auto coldResult = run(spam,fresh,c,A::Scan,coldSample);
    require(coldResult.verdict == V::Spam
        && coldResult.results.value("bogofilter").toMap().value("verdict").toString() == "unsure"
        && !coldResult.results.value("bogofilter").toMap().contains("score"),
        "fresh untrained bogo cannot veto a positive SA result or fabricate a score");
    auto coldConsensus = c; coldConsensus.combination = "all";
    require(LocalSpam::saveConfig(fresh,coldConsensus), "fresh unanimous config");
    require(run(spam,fresh,coldConsensus,A::Scan,coldSample).verdict == V::Unsure,
        "untrained bogo does not vote for spam in All mode");
    auto coldQuorum = c; coldQuorum.combination = "quorum"; coldQuorum.quorum = 1;
    require(LocalSpam::saveConfig(fresh,coldQuorum), "fresh quorum config");
    require(run(spam,fresh,coldQuorum,A::Scan,coldSample).verdict == V::Spam,
        "one-vote quorum accepts actual SA spam result with untrained bogo");
    require(run(spam,fresh,coldQuorum,A::Ham,"Subject: training example\n\nlegitimate mail").verdict == V::Learned,
        "explicit training creates the previously missing wordlist");
    require(QFile::remove(LocalSpam::directory(fresh,"bogofilter")+"/wordlist.db"), "simulate missing trained database");
    require(run(spam,fresh,coldQuorum,A::Scan,coldSample).verdict == V::Error,
        "a missing previously trained database is a real error and blocks filing");
    auto oldPolicy = c.toMap();
    oldPolicy.remove("combination"); oldPolicy.remove("quorum");
    oldPolicy.insert("requireAll", true);
    require(LocalSpam::Config::fromMap(oldPolicy).combination == "all", "v2 consensus migration");
    oldPolicy.insert("requireAll", false);
    require(LocalSpam::Config::fromMap(oldPolicy).combination == "any", "v2 any migration");
    auto intermediate = c;
    intermediate.engines.append(QStringLiteral("future-engine"));
    intermediate.combination = "quorum"; intermediate.quorum = 2;
    require(intermediate.requiredVotes() == 2, "intermediate two-of-three quorum");
    intermediate.combination = "all";
    require(intermediate.requiredVotes() == 3, "all three");
    intermediate.combination = "any";
    require(intermediate.requiredVotes() == 1, "any of three");
    auto reduced = c.toMap();
    reduced.insert("combination", "quorum"); reduced.insert("quorum", 9);
    require(LocalSpam::Config::fromMap(reduced).quorum == 2, "quorum bounded to enabled engine count");
    reduced.insert("engines", QStringList{QStringLiteral("bogofilter")});
    require(LocalSpam::Config::fromMap(reduced).quorum == 1, "quorum follows engine removal");
    // A previous rescue in one engine must win over the other engine's
    // raw spam verdict even after a new engine is enabled.
    const QString rescuedAccount = "rescued@example.org";
    auto rescueConfig = c;
    rescueConfig.engines = {QStringLiteral("bogofilter")};
    require(LocalSpam::saveConfig(rescuedAccount,rescueConfig), "save single-engine rescue config");
    require(run(spam,rescuedAccount,rescueConfig,A::Ham,raw).verdict == V::Learned, "previous manual rescue");
    require(LocalSpam::saveConfig(rescuedAccount,c), "enable second engine after rescue");
    require(run(spam,rescuedAccount,c,A::Scan,raw).verdict == V::Ham, "new engine cannot undo earlier rescue");
    const QByteArray disagreement = "Subject: disagreement\n\ndisagree";
    auto result = run(spam,a,c,A::Scan,disagreement);
    require(result.verdict == V::Spam && result.results.size() == 2, "any-positive rule uses both engines");
    require(result.results.value("spamassassin").toMap().value("score").toDouble() == 9.0,
        "SpamAssassin actual score retained");
    require(std::abs(result.results.value("bogofilter").toMap().value("score").toDouble() - .1) < .000001,
        "Bogofilter actual score retained independently");
    c.combination = "all";
    require(LocalSpam::saveConfig(a,c) && LocalSpam::config(a)==c, "persist consensus mode");
    require(run(spam,a,c,A::Scan,disagreement).verdict == V::Unsure, "consensus does not file conflicting results");
    require(run(spam,a,c,A::Scan,"Subject: positive\n\nspam").verdict == V::Spam, "consensus when both agree");
    c.combination = "quorum"; c.quorum = 2;
    require(LocalSpam::saveConfig(a,c) && LocalSpam::config(a)==c, "persist two-vote quorum");
    require(run(spam,a,c,A::Scan,disagreement).verdict == V::Unsure, "quorum rejects one positive of two");
    require(run(spam,a,c,A::Scan,"Subject: positive\n\nspam").verdict == V::Spam, "quorum accepts two positives");
    c.quorum = 1;
    require(LocalSpam::saveConfig(a,c), "save one-vote quorum");
    require(run(spam,a,c,A::Scan,disagreement).verdict == V::Spam, "quorum accepts one positive of two");
    require(run(spam,a,c,A::Scan,"Subject: partial\n\nbogoerror").verdict == V::Error, "quorum never overrides a failed filter");
    c.combination = "any";
    require(LocalSpam::saveConfig(a,c), "restore any-positive mode");
    result=run(spam,a,c,A::Scan,"Subject: partial\n\nbogoerror");
    require(result.verdict == V::Error && result.results.size() == 2
        && result.results.value("spamassassin").toMap().contains("score")
        && !result.results.value("bogofilter").toMap().contains("score"), "partial failure blocks moves but retains successful scores");
    const QByteArray both = "Subject: train all\n\nunique training sample";
    require(run(spam,a,c,A::Ham,both).verdict == V::Learned, "teach every enabled engine");
    require(run(spam,a,c,A::Scan,both).verdict == V::Ham, "manual decision survives both raw classifier scores");
    // Debugging is independent from the filtering policy and from other accounts.
    const QString logA = LocalSpam::debugLogPath(a), logB = LocalSpam::debugLogPath(b);
    require(!LocalSpam::debugLogging(a) && !LocalSpam::debugLogging(b)
        && !QFileInfo::exists(logA) && !QFileInfo::exists(logB), "debug log is strictly opt-in");
    require(LocalSpam::setDebugLogging(a, true) && LocalSpam::debugLogging(a)
        && !LocalSpam::debugLogging(b) && LocalSpam::config(a) == c,
        "debug toggle is per-account and independent of classification config");
    const QString unused = "unconfigured@example.org";
    require(LocalSpam::setDebugLogging(unused, true) && !LocalSpam::config(unused).enabled
        && !QFileInfo::exists(LocalSpam::directory(unused) + "/settings.ini"),
        "debugging does not create or enable external filter configuration");
    const QByteArray secret = "From: private-sender@example.invalid\nSubject: PRIVATE_SUBJECT\n\nPRIVATE_BODY";
    const auto context = LocalSpam::debugContext("PRIVATE_FOLDER", 42, "manual_scan");
    require(run(spam,a,c,A::Scan,secret,context).verdict == V::Spam, "debugging preserves verdict");
    require(run(spam,b,second,A::Scan,secret,context).verdict == V::Spam && !QFileInfo::exists(logB),
        "debugging first account never logs second");
    QFile debug(logA);
    require(debug.open(QIODevice::ReadOnly), "open private debug log");
    const QByteArray debugBytes = debug.readAll(); debug.close();
    require(!debugBytes.contains("PRIVATE_SUBJECT") && !debugBytes.contains("PRIVATE_BODY")
        && !debugBytes.contains("private-sender") && !debugBytes.contains("PRIVATE_FOLDER")
        && !debugBytes.contains(a.toUtf8()), "no private message data, addresses or folder names in log");
    bool started = false, finished = false;
    for (const auto &line : debugBytes.split('\n')) {
        if (line.isEmpty()) continue;
        QJsonParseError error;
        const auto json = QJsonDocument::fromJson(line, &error).object();
        require(error.error == QJsonParseError::NoError && !json.value("time").toString().isEmpty(),
            "each debug record is valid timestamped JSON");
        if (json.value("event").toString() == "classification_started") started = true;
        if (json.value("event").toString() == "classification_finished") {
            const auto results = json.value("results").toObject();
            finished = json.value("verdict").toString() == "spam" && json.value("uid").toString() == "42"
                && json.value("positive_votes").toInt() == 2 && json.value("required_votes").toInt() == 1
                && results.value("spamassassin").toObject().value("score").toDouble() == 9.0
                && results.value("bogofilter").toObject().value("score").toDouble() > .99;
        }
    }
    require(started && finished, "debug records include individual scores and aggregate votes");
    require(!(QFileInfo(logA).permissions() & (QFileDevice::ReadGroup | QFileDevice::WriteGroup
        | QFileDevice::ExeGroup | QFileDevice::ReadOther | QFileDevice::WriteOther | QFileDevice::ExeOther)),
        "debug file has owner-only permissions");
    require(LocalSpam::setDebugLogging(a, false) && !LocalSpam::debugLogging(a), "disable debug immediately");
    require(run(spam,a,c,A::Scan,secret,context).verdict == V::Spam, "disabling debugging preserves verdict");
    require(debug.open(QIODevice::ReadOnly), "read retained log after disabling");
    require(debug.readAll() == debugBytes, "disabled log receives no further entries and is retained"); debug.close();
    require(LocalSpam::setDebugLogging(a, true), "reenable debug");
    require(debug.open(QIODevice::ReadWrite) && debug.resize(LocalSpam::debugLogLimit), "fill log to rotation limit");
    debug.close();
    require(LocalSpam::debugLog(a, "rotation_test") && QFileInfo(logA + ".1").size() == LocalSpam::debugLogLimit
        && QFileInfo(logA).size() < LocalSpam::debugLogLimit, "rotate bounded log");
    require(debug.open(QIODevice::ReadWrite) && debug.resize(LocalSpam::debugLogLimit), "fill second log"); debug.close();
    require(LocalSpam::debugLog(a, "second_rotation_test") && QFileInfo(logA + ".1").size() == LocalSpam::debugLogLimit
        && QFileInfo(logA).size() < LocalSpam::debugLogLimit, "replace old backup instead of growing indefinitely");
    // Refuse to follow a symlink while logging. Classifier results must still work.
    QFile sentinel(tmp.path() + "/sentinel");
    require(sentinel.open(QIODevice::WriteOnly) && sentinel.write("unchanged") == 9, "debug symlink sentinel"); sentinel.close();
    require(QFile::remove(logA + ".1") && QFile::link(sentinel.fileName(), logA + ".1"), "simulate unsafe backup path");
    require(!LocalSpam::debugLog(a, "unsafe_path") && run(spam,a,c,A::Scan,secret,context).verdict == V::Spam,
        "logging failure never changes classification");
    require(sentinel.open(QIODevice::ReadOnly) && sentinel.readAll() == "unchanged", "do not touch symlink target"); sentinel.close();
    require(QFile::remove(logA + ".1") && LocalSpam::setDebugLogging(a, false), "clean isolated logging test");
    c.enabled=false;
    require(LocalSpam::saveConfig(a,c), "disable external filtering");
    require(run(spam,a,c,A::Scan,raw).verdict == V::Error, "disabled cannot run process");
    qInfo("localspamtest: all checks passed");
    return 0;
}
