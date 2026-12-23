#pragma once
// Sayfaların ortak kullandığı küçük arayüz yardımcıları.

#include <QHeaderView>
#include <QLabel>
#include <QTableWidget>
#include <QVBoxLayout>
#include <string>

namespace ui {

inline QString str(const std::string& v) { return QString::fromStdString(v); }

inline QVBoxLayout* pageLayout(QWidget* w)
{
    w->setObjectName("Page");
    auto* l = new QVBoxLayout(w);
    l->setContentsMargins(24, 8, 24, 20);
    l->setSpacing(12);
    return l;
}

inline QLabel* mutedLabel(const QString& t, QWidget* parent)
{
    auto* l = new QLabel(t, parent);
    l->setObjectName("Muted");
    return l;
}

inline QTableWidget* makeSimpleTable(const QStringList& headers, QWidget* parent)
{
    auto* t = new QTableWidget(0, headers.size(), parent);
    t->setHorizontalHeaderLabels(headers);
    t->verticalHeader()->hide();
    t->verticalHeader()->setDefaultSectionSize(28);
    t->setShowGrid(false);
    t->setSelectionBehavior(QAbstractItemView::SelectRows);
    t->setSelectionMode(QAbstractItemView::SingleSelection);
    t->setEditTriggers(QAbstractItemView::NoEditTriggers);
    t->horizontalHeader()->setHighlightSections(false);
    t->horizontalHeader()->setDefaultAlignment(Qt::AlignLeft | Qt::AlignVCenter);
    t->horizontalHeader()->setStretchLastSection(true);
    t->setSortingEnabled(true);
    t->setFrameShape(QFrame::NoFrame);
    return t;
}

// Numeric-aware table item
class NumItem : public QTableWidgetItem
{
public:
    NumItem(const QString& text, double key) : QTableWidgetItem(text), key_(key)
    {
        setTextAlignment(Qt::AlignRight | Qt::AlignVCenter);
    }
    bool operator<(const QTableWidgetItem& o) const override
    {
        auto* n = dynamic_cast<const NumItem*>(&o);
        return n ? key_ < n->key_ : QTableWidgetItem::operator<(o);
    }

private:
    double key_;
};

inline QString serviceName(uint16_t port)
{
    switch (port)
    {
    case 20: case 21: return "FTP";
    case 22: return "SSH";
    case 23: return "Telnet";
    case 25: case 587: return "SMTP";
    case 53: return "DNS";
    case 67: case 68: return "DHCP";
    case 80: case 8080: case 8000: return "HTTP";
    case 110: return "POP3";
    case 123: return "NTP";
    case 137: case 138: case 139: return "NetBIOS";
    case 143: return "IMAP";
    case 161: case 162: return "SNMP";
    case 389: return "LDAP";
    case 443: return "HTTPS / QUIC";
    case 445: return "SMB";
    case 465: return "SMTPS";
    case 853: return "DNS over TLS";
    case 993: return "IMAPS";
    case 995: return "POP3S";
    case 1900: return "SSDP";
    case 3306: return "MySQL";
    case 3389: return "RDP";
    case 5353: return "mDNS";
    case 5355: return "LLMNR";
    case 5432: return "PostgreSQL";
    case 5900: return "VNC";
    default: return port >= 49152 ? "Geçici port" : "";
    }
}

} // namespace ui
