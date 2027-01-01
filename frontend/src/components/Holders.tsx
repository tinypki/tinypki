import {Alert, Drawer, Skeleton, Table, type TableColumnsType, Tag, Typography} from "antd";
import {Link} from "react-router";

import {useHolders} from "../api/queries";
import type {Holder, Holders} from "../api/types";
import {describeHolders} from "../lib/gateway";
import {QueryError} from "./Page";
import {Empty} from "./Tags";
import {TimeText} from "./TimeText";

const COLUMNS: TableColumnsType<Holder> = [
    {
        title: "Certificate", dataIndex: "name",
        render: (name: string, o) => <>
            <Link to={`/certificates/${o.serial_no}`} title={o.serial_no}>{name}</Link>
            {o.change && (
                <Tag color={o.change === "GAINS" ? "success" : "error"} style={{marginInlineStart: 8}}>
                    {o.change === "GAINS" ? "Gains" : "Loses"}
                </Tag>
            )}
        </>,
    },
    {title: "Blueprint", dataIndex: "blueprint", render: (value: string | null) => value ?? <Empty/>},
    {title: "Until", dataIndex: "time_not_after", render: (value: string) => <TimeText value={value}/>},
];

const WHY: TableColumnsType<Holder>[number] = {
    title: "Why", key: "why",
    render: (_, o) => [...o.collaborators.map((name) => `By name: ${name}`), ...o.groups.map((name) => `Member of ${name}`)].join("; "),
};

export function HoldersTable({holders, why = false}: {
    holders: Holders;
    /** Only for services: whoever belongs to a group does because of its rules. */
    why?: boolean;
}) {
    return (
        <Table size="small" rowKey="serial_no" dataSource={holders.certificates} scroll={{x: 480}}
               columns={why ? [...COLUMNS, WHY] : COLUMNS} locale={{emptyText: "Nobody."}}
               pagination={{pageSize: 20, hideOnSinglePage: true, showSizeChanger: false}}
               footer={holders.certificates.length < holders.count ? () => `Only ${holders.certificates.length} of them are shown.` : undefined}/>
    );
}

/** What a change that hasn't been saved would mean. */
export function HoldersPreview({holders, why}: { holders: Holders; why?: boolean }) {
    return (
        <>
            <Alert type={holders.lose ? "warning" : "info"} showIcon style={{marginBottom: 12}} title={describeHolders(holders)}/>
            <HoldersTable holders={holders} why={why}/>
        </>
    );
}

export function HoldersDrawer({kind, name, onClose}: { kind: "service" | "group"; name: string; onClose: () => void }) {
    const {data, error, refetch} = useHolders(kind, name);

    return (
        <Drawer open size={700} onClose={onClose} title={kind === "service" ? `Who can use ${name}` : `Members of ${name}`}>
            <Typography.Paragraph type="secondary">
                Valid certificates at the moment.{" "}
                {kind === "group" && "A service also has to accept certificates of their provisioner."}
            </Typography.Paragraph>
            <QueryError error={error} onRetry={() => void refetch()}/>
            {data ? <HoldersTable holders={data} why={kind === "service"}/> : !error && <Skeleton active/>}
        </Drawer>
    );
}
