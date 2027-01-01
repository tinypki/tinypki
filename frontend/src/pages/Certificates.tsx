import {Card, Table, type TableColumnsType, Typography} from "antd";
import {Link} from "react-router";

import {useBlueprints, useCertificates} from "../api/queries";
import type {Certificate} from "../api/types";
import {FilterSearch, FilterSelect, named, useFilters} from "../components/Filters";
import {Page, QueryError} from "../components/Page";
import {Empty, StatusTag, Tags} from "../components/Tags";
import {TimeText} from "../components/TimeText";
import {certificateStatus, certificateTitle} from "../lib/certificates";

const STATUSES = [
    {value: "VALID", label: "Valid"},
    {value: "EXPIRING", label: "Expires within 30 days"},
    {value: "EXPIRED", label: "Expired"},
    {value: "REVOKED", label: "Revoked"},
];

const COLUMNS: TableColumnsType<Certificate> = [
    {
        title: "Subject",
        key: "subject",
        width: 180,
        render: (_, cert) => (
            <Link to={`/certificates/${cert.serial_no}`} title={cert.subject_name ?? undefined}
                  style={{wordBreak: "break-word"}}>
                {certificateTitle(cert)}
            </Link>
        ),
    },
    {
        title: "Alternative names",
        dataIndex: "subject_alt_names",
        width: 220,
        render: (names: string[] | null) => <Tags values={names}/>,
    },
    {title: "Status", key: "status", width: 110, render: (_, cert) => <StatusTag status={certificateStatus(cert)}/>},
    {title: "Valid from", dataIndex: "time_not_before", width: 150, render: (v: string) => <TimeText value={v}/>},
    {title: "Valid until", dataIndex: "time_not_after", width: 150, render: (v: string) => <TimeText value={v}/>},
    {
        title: "Extended key usage",
        dataIndex: "ext_key_usage",
        width: 180,
        render: (usage: string[] | null) => <Tags values={usage}/>,
    },
    {title: "Provisioner", dataIndex: "provisioner_name", width: 130, render: (v: string | null) => v ?? <Empty/>},
    {
        title: "Serial number",
        dataIndex: "serial_no",
        width: 190,
        render: (serial: string) => (
            <Typography.Text className="mono" copyable={{text: serial}} title={serial}>
                {serial.length > 14 ? `${serial.slice(0, 14)}…` : serial}
            </Typography.Text>
        ),
    },
];

export default function Certificates() {
    const {params, setParams, changedParams, change, filtered, search, values: {status, blueprint}} = useFilters("status", "blueprint");
    const {data: blueprints} = useBlueprints();
    const page = Math.max(1, Number.parseInt(params.get("page") ?? "", 10) || 1);
    const {data, error, isPending, isPlaceholderData, refetch} =
        useCertificates({search, page, cursor: params.get("cursor"), status, blueprint});

    const goTo = (nextPage: number) => {
        const next = changedParams();

        if (nextPage > 1) {
            next.set("page", String(nextPage));

            // certificates issued in the meantime must not shift the pages
            if (data?.pages.cursor) {
                next.set("cursor", data.pages.cursor);
            }
        }

        setParams(next);
    };

    return (
        <Page
            title="Certificates"
            description="Every X.509 certificate issued by your Step CA, newest first."
            actions={<>
                <FilterSelect label="status" value={status} options={STATUSES} onChange={(value) => change({status: value})}/>
                <FilterSelect label="blueprint" value={blueprint} options={named(blueprints?.map((o) => o.name))}
                              onChange={(value) => change({blueprint: value})}/>
                <FilterSearch value={search} placeholder="Name, serial number or fingerprint" label="Search certificates"
                              onSearch={(value) => change({search: value})}/>
            </>}
        >
            <QueryError error={error} onRetry={() => void refetch()}/>
            <Card styles={{body: {padding: 0}}}>
                <Table
                    rowKey="serial_no"
                    size="middle"
                    columns={COLUMNS}
                    dataSource={data?.result.data}
                    loading={isPending || isPlaceholderData}
                    scroll={{x: 1250}}
                    locale={{emptyText: filtered ? "No certificates match." : "No certificates yet."}}
                    pagination={{
                        current: page,
                        pageSize: data?.pages.page_size ?? 100,
                        total: data?.result.count ?? 0,
                        showSizeChanger: false,
                        showTotal: (total, [from, to]) => `${from}–${to} of ${total}`,
                        style: {padding: "0 16px"},
                        onChange: goTo,
                    }}
                />
            </Card>
        </Page>
    );
}
