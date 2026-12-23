#include "livecapture.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QMap>
#include <QProcess>
#include <QStandardPaths>

#include "agk/capture.h"

#ifdef Q_OS_WIN
// clang-format off
#include <windows.h>
#include <shellapi.h>
// clang-format on
#endif

using namespace agk;

LiveCapture::LiveCapture(QObject* parent) : QObject(parent)
{
    timer_.setInterval(500);
    connect(&timer_, &QTimer::timeout, this, &LiveCapture::poll);
}

LiveCapture::~LiveCapture()
{
    if (active_) stop(); // yardımcı süreç ayrıca bu sürecin kapandığını da izler
#ifdef Q_OS_WIN
    if (process_) CloseHandle(process_);
#endif
}

QString LiveCapture::outputDir()
{
    QString dir = QDir(QStandardPaths::writableLocation(QStandardPaths::DocumentsLocation)).filePath("AgKalkan/Yakalamalar");
    QDir().mkpath(dir);
    return dir;
}

QString LiveCapture::start(const NetInterface& itf, int durationSec, const QString& engine)
{
    if (active_) return "Yakalama zaten sürüyor.";
    itf_ = itf;
    duration_ = durationSec;
    engine_ = engine;
    stopping_ = false;
    clockStarted_ = false;
    QString stamp = QDateTime::currentDateTime().toString("yyyyMMdd_HHmmss");
    outFile_ = QDir(outputDir()).filePath("yakalama_" + stamp + ".pcapng");
    QString base = QDir(QStandardPaths::writableLocation(QStandardPaths::TempLocation))
                       .filePath(QString("agkalkan_%1_%2").arg(QCoreApplication::applicationPid()).arg(stamp));
    stopFile_ = base + ".stop";
    statusFile_ = base + ".status";
    QFile::remove(stopFile_);
    QFile::remove(statusFile_);
#ifdef Q_OS_WIN
    const bool elevate = (engine_ == "windows" || !npcapAvailable()) && !isElevated();
#else
    const bool elevate = !isElevated();
#endif
    QString err = launch(elevate);
    if (!err.isEmpty()) return err;
    active_ = true;
    timer_.start();
    return "";
}

QString LiveCapture::launch(bool elevated)
{
    elevated_ = elevated;
#ifdef Q_OS_WIN
    const QString exe = QDir(QCoreApplication::applicationDirPath()).filePath("agkalkan-cli.exe");
#else
    QString exe = QDir(QCoreApplication::applicationDirPath()).filePath("agkalkan-cli");
    if (!QFileInfo::exists(exe)) exe = QDir(QCoreApplication::applicationDirPath()).filePath("../agkalkan-cli");
#endif
    if (!QFileInfo::exists(exe)) return "agkalkan-cli bulunamadı; uygulamayı yeniden kurun.";
    QStringList args{"capture", "-i", QString::fromStdString(itf_.id), "-w", QDir::toNativeSeparators(outFile_),
                     "--stop-file", QDir::toNativeSeparators(stopFile_), "--status-file", QDir::toNativeSeparators(statusFile_),
                     "--parent-pid", QString::number(QCoreApplication::applicationPid())};
    if (engine_ != "auto") args << "--engine" << engine_;
    if (duration_ > 0) args << "-t" << QString::number(duration_);
#ifdef Q_OS_WIN
    if (process_) CloseHandle(process_);
    process_ = nullptr;
    QString params;
    for (const QString& a : args) params += "\"" + a + "\" ";
    const std::wstring wexe = QDir::toNativeSeparators(exe).toStdWString();
    const std::wstring wpar = params.toStdWString();
    SHELLEXECUTEINFOW si{};
    si.cbSize = sizeof(si);
    si.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI;
    si.lpVerb = elevated ? L"runas" : L"open";
    si.lpFile = wexe.c_str();
    si.lpParameters = wpar.c_str();
    si.nShow = SW_HIDE;
    if (!ShellExecuteExW(&si))
        return GetLastError() == ERROR_CANCELLED ? "Yönetici izni verilmedi. Canlı yakalama için bu izin gerekiyor."
                                                 : "Yakalama süreci başlatılamadı.";
    process_ = si.hProcess;
#else
    if (process_) process_->deleteLater();
    process_ = new QProcess(this);
    if (elevated)
        process_->start("pkexec", QStringList{QFileInfo(exe).absoluteFilePath()} + args);
    else
        process_->start(exe, args);
    if (!process_->waitForStarted(3000)) return "Yakalama süreci başlatılamadı.";
#endif
    return "";
}

void LiveCapture::stop()
{
    if (!active_) return;
    stopping_ = true;
    QFile f(stopFile_);
    if (f.open(QIODevice::WriteOnly)) f.write("1");
}

bool LiveCapture::processRunning(int& exitCode)
{
#ifdef Q_OS_WIN
    if (process_ && WaitForSingleObject(process_, 0) == WAIT_TIMEOUT) return true;
    DWORD code = 1;
    if (process_) GetExitCodeProcess(process_, &code);
    exitCode = static_cast<int>(code);
    return false;
#else
    if (process_ && process_->state() != QProcess::NotRunning) return true;
    exitCode = process_ ? process_->exitCode() : 1;
    return false;
#endif
}

void LiveCapture::poll()
{
    int exitCode = 0;
    const bool alive = processRunning(exitCode);
    QMap<QString, QString> kv;
    QFile f(statusFile_);
    if (f.open(QIODevice::ReadOnly))
        for (const QByteArray& line : f.readAll().split('\n'))
        {
            int eq = static_cast<int>(line.indexOf('='));
            if (eq > 0) kv[QString::fromUtf8(line.left(eq))] = QString::fromUtf8(line.mid(eq + 1));
        }
    f.close();
    if (kv["state"] == "running" && !clockStarted_)
    {
        clock_.start();
        clockStarted_ = true;
    }
    if (clockStarted_ && !kv.isEmpty())
    {
        Status st;
        st.running = kv["state"] == "running" && !stopping_;
        st.engine = kv["engine"];
        st.elapsedMs = clock_.elapsed();
        st.packets = kv["packets"].toLongLong();
        st.bytes = kv["bytes"].toLongLong();
        st.dropped = kv["dropped"].toLongLong();
        emit progress(st);
    }
    if (alive) return;
    if (exitCode == CAPTURE_NEEDS_ADMIN && !elevated_ && !stopping_)
    {
        QString err = launch(true); // Npcap yalnızca yöneticilere açık kurulmuş olabilir
        if (!err.isEmpty()) done(false, err);
        return;
    }
    done(exitCode == CAPTURE_OK, exitCode == CAPTURE_OK ? QString()
                                 : kv["message"].isEmpty() ? QString("Yakalama süreci beklenmedik biçimde kapandı (kod %1).").arg(exitCode)
                                                           : kv["message"]);
}

void LiveCapture::done(bool ok, const QString& message)
{
    timer_.stop();
    active_ = false;
    QFile::remove(stopFile_);
    QFile::remove(statusFile_);
    emit finished(ok, message);
}
