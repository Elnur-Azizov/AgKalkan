#pragma once

#include <QAbstractTableModel>
#include <QString>
#include <memory>
#include <vector>

#include "agk/analyzer.h"

using ResultPtr = std::shared_ptr<const agk::AnalysisResult>;

// Simple display filter: space separated terms, all must match.
//   tcp | udp | dns | http | tls | arp | icmp ...  protocol
//   192.168.1.5 | ip 192.168.1.5                   address (src or dst)
//   src 10.0.0.1 | dst 10.0.0.1                    direction
//   port 443 | :443                                port (src or dst)
//   cred                                           packets with credentials
//   anything else                                  case-insensitive text in info / host
class PacketFilter
{
public:
    bool parse(const QString& text, QString* error = nullptr);
    bool empty() const { return terms_.empty(); }
    bool match(const agk::Packet& p) const;

private:
    struct Term
    {
        enum Kind
        {
            Proto,
            Ip,
            SrcIp,
            DstIp,
            Port,
            Cred,
            Text
        } kind;
        agk::Proto proto = agk::Proto::Unknown;
        agk::IpAddr ip;
        uint16_t port = 0;
        std::string text;
    };
    std::vector<Term> terms_;
};

class PacketModel : public QAbstractTableModel
{
    Q_OBJECT
public:
    enum Column
    {
        ColNo,
        ColTime,
        ColSource,
        ColDest,
        ColProto,
        ColLength,
        ColInfo,
        ColCount
    };

    using QAbstractTableModel::QAbstractTableModel;

    void setResult(ResultPtr r);
    void appendNew(); // canlı yakalamada result'a eklenen paketleri gösterir
    bool setFilter(const QString& text, QString* error);
    int rowCount(const QModelIndex& parent = {}) const override;
    int columnCount(const QModelIndex& parent = {}) const override;
    QVariant data(const QModelIndex& index, int role) const override;
    QVariant headerData(int section, Qt::Orientation o, int role) const override;
    void sort(int column, Qt::SortOrder order) override;

    const agk::Packet* packetAt(int row) const;
    int rowForNumber(uint32_t number) const;
    size_t totalCount() const;

private:
    ResultPtr result_;
    std::vector<uint32_t> rows_; // indexes into result_->packets
    size_t seen_ = 0;
    PacketFilter filter_;
    int sortColumn_ = ColNo;
    Qt::SortOrder sortOrder_ = Qt::AscendingOrder;
};

class AlertModel : public QAbstractTableModel
{
    Q_OBJECT
public:
    enum Column
    {
        ColSeverity,
        ColTitle,
        ColSource,
        ColDest,
        ColConfidence,
        ColCount_,
        ColTime,
        ColCount
    };
    using QAbstractTableModel::QAbstractTableModel;

    void setResult(ResultPtr r);
    void setFilter(int minSeverity, const QString& text);
    int rowCount(const QModelIndex& parent = {}) const override;
    int columnCount(const QModelIndex& parent = {}) const override;
    QVariant data(const QModelIndex& index, int role) const override;
    QVariant headerData(int section, Qt::Orientation o, int role) const override;
    const agk::Alert* alertAt(int row) const;

private:
    ResultPtr result_;
    std::vector<uint32_t> rows_;
};

class ConversationModel : public QAbstractTableModel
{
    Q_OBJECT
public:
    enum Column
    {
        ColA,
        ColB,
        ColApp,
        ColProto,
        ColPackets,
        ColBytes,
        ColAtoB,
        ColBtoA,
        ColStart,
        ColDuration,
        ColCount
    };
    using QAbstractTableModel::QAbstractTableModel;

    void setResult(ResultPtr r);
    void setFilter(const QString& text);
    int rowCount(const QModelIndex& parent = {}) const override;
    int columnCount(const QModelIndex& parent = {}) const override;
    QVariant data(const QModelIndex& index, int role) const override;
    QVariant headerData(int section, Qt::Orientation o, int role) const override;
    void sort(int column, Qt::SortOrder order) override;
    const agk::Conversation* conversationAt(int row) const;

private:
    ResultPtr result_;
    std::vector<uint32_t> rows_;
    int sortColumn_ = ColBytes;
    Qt::SortOrder sortOrder_ = Qt::DescendingOrder;
};

// Role used to carry the severity value for the pill delegate.
constexpr int SeverityRole = Qt::UserRole + 10;
QString endpointText(const agk::IpAddr& ip, uint16_t port, agk::Proto l4);
