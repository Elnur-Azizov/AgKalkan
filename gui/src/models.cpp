#include "models.h"

#include <QFont>
#include <QFontDatabase>
#include <algorithm>
#include <cstring>

#include "theme.h"

using namespace agk;

namespace {

QString s(const std::string& v) { return QString::fromStdString(v); }

QString sourceText(const Packet& p)
{
    if (!p.src.empty()) return s(p.src.toString());
    if (p.hasMac) return s(macToString(p.srcMac));
    return QStringLiteral("-");
}

QString destText(const Packet& p)
{
    if (!p.dst.empty()) return s(p.dst.toString());
    if (p.hasMac) return s(macToString(p.dstMac));
    return QStringLiteral("-");
}

bool icontains(const std::string& hay, const std::string& lowerNeedle)
{
    if (lowerNeedle.empty()) return true;
    auto it = std::search(hay.begin(), hay.end(), lowerNeedle.begin(), lowerNeedle.end(),
                          [](char a, char b) { return std::tolower(static_cast<unsigned char>(a)) == b; });
    return it != hay.end();
}

} // namespace

QString endpointText(const IpAddr& ip, uint16_t port, Proto l4)
{
    QString a = s(ip.toString());
    if ((l4 == Proto::TCP || l4 == Proto::UDP) && port)
        return ip.version == 6 ? QString("[%1]:%2").arg(a).arg(port) : QString("%1:%2").arg(a).arg(port);
    return a;
}

// ----------------------------------------------------------- PacketFilter

bool PacketFilter::parse(const QString& text, QString* error)
{
    terms_.clear();
    const QStringList parts = text.simplified().split(' ', Qt::SkipEmptyParts);
    for (int i = 0; i < parts.size(); ++i)
    {
        QString w = parts[i].toLower();
        Term t;
        auto nextIp = [&](Term::Kind k) -> bool {
            if (i + 1 >= parts.size())
            {
                if (error) *error = QString("\"%1\" sonrasında bir IP adresi bekleniyor.").arg(w);
                return false;
            }
            IpAddr ip;
            if (!IpAddr::parse(parts[i + 1].toStdString(), ip))
            {
                if (error) *error = QString("Geçersiz IP adresi: %1").arg(parts[i + 1]);
                return false;
            }
            ++i;
            t.kind = k;
            t.ip = ip;
            return true;
        };

        Proto pr;
        IpAddr ip;
        if (w == "ip" || w == "host")
        {
            if (!nextIp(Term::Ip)) return false;
        }
        else if (w == "src")
        {
            if (!nextIp(Term::SrcIp)) return false;
        }
        else if (w == "dst")
        {
            if (!nextIp(Term::DstIp)) return false;
        }
        else if (w == "port" || w.startsWith(':'))
        {
            QString num = w.startsWith(':') ? w.mid(1) : (i + 1 < parts.size() ? parts[++i] : QString());
            bool ok = false;
            int v = num.toInt(&ok);
            if (!ok || v < 0 || v > 65535)
            {
                if (error) *error = QString("Geçersiz port: %1").arg(num);
                return false;
            }
            t.kind = Term::Port;
            t.port = static_cast<uint16_t>(v);
        }
        else if (w == "cred" || w == "kimlik")
        {
            t.kind = Term::Cred;
        }
        else if (protoFromName(w.toStdString(), pr))
        {
            t.kind = Term::Proto;
            t.proto = pr;
        }
        else if (IpAddr::parse(w.toStdString(), ip))
        {
            t.kind = Term::Ip;
            t.ip = ip;
        }
        else
        {
            t.kind = Term::Text;
            t.text = w.toStdString();
        }
        terms_.push_back(t);
    }
    return true;
}

bool PacketFilter::match(const Packet& p) const
{
    for (const Term& t : terms_)
    {
        switch (t.kind)
        {
        case Term::Proto:
            if (p.proto != t.proto && p.l4 != t.proto &&
                !(t.proto == Proto::IPv4 && p.src.version == 4) && !(t.proto == Proto::IPv6 && p.src.version == 6))
                return false;
            break;
        case Term::Ip:
            if (p.src != t.ip && p.dst != t.ip) return false;
            break;
        case Term::SrcIp:
            if (p.src != t.ip) return false;
            break;
        case Term::DstIp:
            if (p.dst != t.ip) return false;
            break;
        case Term::Port:
            if ((p.l4 != Proto::TCP && p.l4 != Proto::UDP) || (p.srcPort != t.port && p.dstPort != t.port)) return false;
            break;
        case Term::Cred:
            if (!p.hasCredential) return false;
            break;
        case Term::Text:
            if (!icontains(p.info, t.text) && !icontains(p.host, t.text)) return false;
            break;
        }
    }
    return true;
}

// ------------------------------------------------------------ PacketModel

void PacketModel::setResult(ResultPtr r)
{
    beginResetModel();
    result_ = std::move(r);
    rows_.clear();
    if (result_)
    {
        rows_.resize(result_->packets.size());
        for (size_t i = 0; i < rows_.size(); ++i) rows_[i] = static_cast<uint32_t>(i);
    }
    filter_ = PacketFilter();
    seen_ = rows_.size();
    sortColumn_ = ColNo;
    sortOrder_ = Qt::AscendingOrder;
    endResetModel();
}

void PacketModel::appendNew()
{
    if (!result_) return;
    const auto& pk = result_->packets;
    std::vector<uint32_t> add;
    for (; seen_ < pk.size(); ++seen_)
        if (filter_.empty() || filter_.match(pk[seen_])) add.push_back(static_cast<uint32_t>(seen_));
    if (add.empty()) return;
    const bool front = sortColumn_ == ColNo && sortOrder_ == Qt::DescendingOrder;
    const int at = front ? 0 : static_cast<int>(rows_.size());
    beginInsertRows({}, at, at + static_cast<int>(add.size()) - 1);
    if (front) rows_.insert(rows_.begin(), add.rbegin(), add.rend());
    else rows_.insert(rows_.end(), add.begin(), add.end());
    endInsertRows();
}

bool PacketModel::setFilter(const QString& text, QString* error)
{
    PacketFilter f;
    if (!f.parse(text, error)) return false;
    beginResetModel();
    rows_.clear();
    if (result_)
    {
        const auto& pk = result_->packets;
        rows_.reserve(f.empty() ? pk.size() : pk.size() / 4);
        for (size_t i = 0; i < pk.size(); ++i)
            if (f.empty() || f.match(pk[i])) rows_.push_back(static_cast<uint32_t>(i));
        seen_ = pk.size();
    }
    filter_ = f;
    endResetModel();
    if (sortColumn_ != ColNo || sortOrder_ != Qt::AscendingOrder) sort(sortColumn_, sortOrder_);
    return true;
}

int PacketModel::rowCount(const QModelIndex& parent) const { return parent.isValid() ? 0 : static_cast<int>(rows_.size()); }
int PacketModel::columnCount(const QModelIndex& parent) const { return parent.isValid() ? 0 : ColCount; }

const Packet* PacketModel::packetAt(int row) const
{
    if (!result_ || row < 0 || row >= static_cast<int>(rows_.size())) return nullptr;
    return &result_->packets[rows_[static_cast<size_t>(row)]];
}

int PacketModel::rowForNumber(uint32_t number) const
{
    for (size_t i = 0; i < rows_.size(); ++i)
        if (result_->packets[rows_[i]].number == number) return static_cast<int>(i);
    return -1;
}

size_t PacketModel::totalCount() const { return result_ ? result_->packets.size() : 0; }

QVariant PacketModel::data(const QModelIndex& index, int role) const
{
    const Packet* p = packetAt(index.row());
    if (!p) return {};
    if (role == Qt::DisplayRole)
    {
        switch (index.column())
        {
        case ColNo: return p->number;
        case ColTime:
        {
            double rel = static_cast<double>(p->tsUs - result_->stats.firstTsUs) / 1e6;
            return QString::number(rel, 'f', 6);
        }
        case ColSource: return sourceText(*p);
        case ColDest: return destText(*p);
        case ColProto: return QString::fromUtf8(protoName(p->proto));
        case ColLength: return p->origLen;
        case ColInfo: return s(p->info);
        }
    }
    else if (role == Qt::ToolTipRole && index.column() == ColTime)
    {
        return s(formatTimestamp(p->tsUs, true));
    }
    else if (role == Qt::ToolTipRole && index.column() == ColInfo)
    {
        return s(p->info);
    }
    else if (role == Qt::ForegroundRole)
    {
        if (p->malformed) return Theme::current().severity(Severity::High);
        if (p->hasCredential && (index.column() == ColProto || index.column() == ColInfo))
            return Theme::current().severity(Severity::Critical);
        if (index.column() == ColNo || index.column() == ColTime) return Theme::current().muted;
    }
    else if (role == Qt::TextAlignmentRole)
    {
        if (index.column() == ColNo || index.column() == ColLength)
            return QVariant(Qt::AlignRight | Qt::AlignVCenter);
        return QVariant(Qt::AlignLeft | Qt::AlignVCenter);
    }
    return {};
}

QVariant PacketModel::headerData(int section, Qt::Orientation o, int role) const
{
    if (o != Qt::Horizontal || role != Qt::DisplayRole) return {};
    static const char* names[] = {"No", "Zaman (sn)", "Kaynak", "Hedef", "Protokol", "Uzunluk", "Bilgi"};
    return QString::fromUtf8(names[section]);
}

void PacketModel::sort(int column, Qt::SortOrder order)
{
    if (!result_) return;
    sortColumn_ = column;
    sortOrder_ = order;
    const auto& pk = result_->packets;
    emit layoutAboutToBeChanged();
    auto cmp = [&](uint32_t a, uint32_t b) -> bool {
        const Packet& x = pk[a];
        const Packet& y = pk[b];
        switch (column)
        {
        case ColTime: return x.tsUs < y.tsUs || (x.tsUs == y.tsUs && x.number < y.number);
        case ColSource: return x.src < y.src || (x.src == y.src && x.number < y.number);
        case ColDest: return x.dst < y.dst || (x.dst == y.dst && x.number < y.number);
        case ColProto:
        {
            int c = std::strcmp(protoName(x.proto), protoName(y.proto));
            return c < 0 || (c == 0 && x.number < y.number);
        }
        case ColLength: return x.origLen < y.origLen || (x.origLen == y.origLen && x.number < y.number);
        case ColInfo: return x.info < y.info;
        default: return x.number < y.number;
        }
    };
    if (order == Qt::AscendingOrder)
        std::stable_sort(rows_.begin(), rows_.end(), cmp);
    else
        std::stable_sort(rows_.begin(), rows_.end(), [&](uint32_t a, uint32_t b) { return cmp(b, a); });
    emit layoutChanged();
}

// ------------------------------------------------------------- AlertModel

void AlertModel::setResult(ResultPtr r)
{
    result_ = std::move(r);
    setFilter(0, QString());
}

void AlertModel::setFilter(int minSeverity, const QString& text)
{
    beginResetModel();
    rows_.clear();
    if (result_)
    {
        std::string needle = text.trimmed().toLower().toStdString();
        for (size_t i = 0; i < result_->alerts.size(); ++i)
        {
            const Alert& a = result_->alerts[i];
            if (static_cast<int>(a.severity) < minSeverity) continue;
            if (!needle.empty() && !icontains(a.title, needle) && !icontains(a.evidence, needle) &&
                !icontains(a.srcText(), needle) && !icontains(a.dstText(), needle) && !icontains(a.ruleId, needle))
                continue;
            rows_.push_back(static_cast<uint32_t>(i));
        }
    }
    endResetModel();
}

int AlertModel::rowCount(const QModelIndex& parent) const { return parent.isValid() ? 0 : static_cast<int>(rows_.size()); }
int AlertModel::columnCount(const QModelIndex& parent) const { return parent.isValid() ? 0 : ColCount; }

const Alert* AlertModel::alertAt(int row) const
{
    if (!result_ || row < 0 || row >= static_cast<int>(rows_.size())) return nullptr;
    const size_t i = rows_[static_cast<size_t>(row)];
    return i < result_->alerts.size() ? &result_->alerts[i] : nullptr;
}

QVariant AlertModel::data(const QModelIndex& index, int role) const
{
    const Alert* a = alertAt(index.row());
    if (!a) return {};
    if (role == SeverityRole) return static_cast<int>(a->severity);
    if (role == Qt::DisplayRole)
    {
        switch (index.column())
        {
        case ColSeverity: return QString::fromUtf8(severityName(a->severity));
        case ColTitle: return s(a->title);
        case ColSource: return s(a->srcText());
        case ColDest: return s(a->dstText());
        case ColConfidence: return QString("%%1").arg(a->confidence);
        case ColCount_: return QVariant::fromValue<qulonglong>(a->count);
        case ColTime: return a->firstTsUs ? s(formatTimestamp(a->firstTsUs)) : QString("-");
        }
    }
    if (role == Qt::ToolTipRole && index.column() == ColTitle) return s(a->title);
    if (role == Qt::ForegroundRole && (index.column() == ColConfidence || index.column() == ColTime))
        return Theme::current().muted;
    if (role == Qt::TextAlignmentRole && (index.column() == ColConfidence || index.column() == ColCount_))
        return QVariant(Qt::AlignRight | Qt::AlignVCenter);
    return {};
}

QVariant AlertModel::headerData(int section, Qt::Orientation o, int role) const
{
    if (o != Qt::Horizontal || role != Qt::DisplayRole) return {};
    static const char* names[] = {"Önem", "Uyarı", "Kaynak", "Hedef", "Güven", "Adet", "İlk görülme"};
    return QString::fromUtf8(names[section]);
}

// ------------------------------------------------------ ConversationModel

void ConversationModel::setResult(ResultPtr r)
{
    result_ = std::move(r);
    setFilter(QString());
}

void ConversationModel::setFilter(const QString& text)
{
    beginResetModel();
    rows_.clear();
    if (result_)
    {
        std::string needle = text.trimmed().toLower().toStdString();
        const auto& cv = result_->stats.conversations();
        for (size_t i = 0; i < cv.size(); ++i)
        {
            if (!needle.empty())
            {
                const auto& c = cv[i];
                std::string hay = c.a.toString() + " " + c.b.toString() + " " + std::to_string(c.portA) + " " +
                                  std::to_string(c.portB) + " " + protoName(c.app) + " " + protoName(c.l4) + " " + c.process +
                                  " " + result_->stats.nameOf(c.a) + " " + result_->stats.nameOf(c.b);
                if (!icontains(hay, needle)) continue;
            }
            rows_.push_back(static_cast<uint32_t>(i));
        }
    }
    endResetModel();
    sort(sortColumn_, sortOrder_);
}

int ConversationModel::rowCount(const QModelIndex& parent) const { return parent.isValid() ? 0 : static_cast<int>(rows_.size()); }
int ConversationModel::columnCount(const QModelIndex& parent) const { return parent.isValid() ? 0 : ColCount; }

const Conversation* ConversationModel::conversationAt(int row) const
{
    if (!result_ || row < 0 || row >= static_cast<int>(rows_.size())) return nullptr;
    return &result_->stats.conversations()[rows_[static_cast<size_t>(row)]];
}

QVariant ConversationModel::data(const QModelIndex& index, int role) const
{
    const Conversation* c = conversationAt(index.row());
    if (!c) return {};
    if (role == Qt::DisplayRole)
    {
        switch (index.column())
        {
        case ColA: return endpointText(c->a, c->portA, c->l4);
        case ColB:
        {
            const std::string name = result_->stats.nameOf(c->b);
            if (name.empty()) return endpointText(c->b, c->portB, c->l4);
            return c->portB ? QString("%1:%2").arg(s(name)).arg(c->portB) : s(name);
        }
        case ColApp: return c->process.empty() ? QString("-") : s(c->process);
        case ColProto:
        {
            QString app = QString::fromUtf8(protoName(c->app));
            QString l4 = QString::fromUtf8(protoName(c->l4));
            return app == l4 || c->app == Proto::Unknown ? l4 : QString("%1 / %2").arg(l4, app);
        }
        case ColPackets: return QVariant::fromValue<qulonglong>(c->packets());
        case ColBytes: return s(formatBytes(c->bytes()));
        case ColAtoB: return s(formatBytes(c->aToB.bytes));
        case ColBtoA: return s(formatBytes(c->bToA.bytes));
        case ColStart:
        {
            double rel = static_cast<double>(c->firstTsUs - result_->stats.firstTsUs) / 1e6;
            return QString::number(rel, 'f', 3);
        }
        case ColDuration: return s(formatDuration(c->lastTsUs - c->firstTsUs));
        }
    }
    if (role == Qt::ToolTipRole && index.column() == ColB) return endpointText(c->b, c->portB, c->l4);
    if (role == Qt::TextAlignmentRole && index.column() >= ColPackets)
        return QVariant(Qt::AlignRight | Qt::AlignVCenter);
    return {};
}

QVariant ConversationModel::headerData(int section, Qt::Orientation o, int role) const
{
    if (o != Qt::Horizontal || role != Qt::DisplayRole) return {};
    static const char* names[] = {"Başlatan", "Karşı taraf", "Uygulama", "Protokol", "Paket", "Veri", "A → B", "B → A", "Başlangıç (sn)", "Süre"};
    return QString::fromUtf8(names[section]);
}

void ConversationModel::sort(int column, Qt::SortOrder order)
{
    if (!result_) return;
    sortColumn_ = column;
    sortOrder_ = order;
    const auto& cv = result_->stats.conversations();
    emit layoutAboutToBeChanged();
    auto key = [&](uint32_t i) -> double {
        const Conversation& c = cv[i];
        switch (column)
        {
        case ColPackets: return static_cast<double>(c.packets());
        case ColAtoB: return static_cast<double>(c.aToB.bytes);
        case ColBtoA: return static_cast<double>(c.bToA.bytes);
        case ColStart: return static_cast<double>(c.firstTsUs);
        case ColDuration: return static_cast<double>(c.lastTsUs - c.firstTsUs);
        case ColBytes: return static_cast<double>(c.bytes());
        default: return 0.0;
        }
    };
    auto cmp = [&](uint32_t a, uint32_t b) -> bool {
        if (column == ColA) return cv[a].a < cv[b].a;
        if (column == ColB) return cv[a].b < cv[b].b;
        if (column == ColApp) return cv[a].process < cv[b].process;
        if (column == ColProto) return std::strcmp(protoName(cv[a].app), protoName(cv[b].app)) < 0;
        return key(a) < key(b);
    };
    if (order == Qt::AscendingOrder)
        std::stable_sort(rows_.begin(), rows_.end(), cmp);
    else
        std::stable_sort(rows_.begin(), rows_.end(), [&](uint32_t a, uint32_t b) { return cmp(b, a); });
    emit layoutChanged();
}
