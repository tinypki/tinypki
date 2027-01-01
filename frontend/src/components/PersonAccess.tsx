import {Flex, Typography} from "antd";
import {Link} from "react-router";

import type {Person} from "../api/types";
import {TimeText} from "./TimeText";

/** What ending somebody's access affects; everything that they have, or a part of it. */
export const AccessList = ({certificates, accounts, invitations}: Pick<Person, "certificates" | "accounts" | "invitations">) => (
    <Flex vertical gap={12} style={{marginBottom: 16}}>
        {certificates.length > 0 && (
            <div>
                <Typography.Text strong>Certificates to be revoked</Typography.Text>
                {certificates.map((o) => (
                    <div key={o.serial_no}>
                        <Link className="mono" to={`/certificates/${o.serial_no}`} title={o.serial_no}>{o.serial_no.slice(0, 12)}…</Link>
                        {" "}{o.blueprint ?? o.provisioner_name ?? ""}{o.panel && ", for this panel"}, until <TimeText value={o.time_not_after}/>
                    </div>
                ))}
            </div>
        )}
        {accounts.length > 0 && (
            <div>
                <Typography.Text strong>Accounts to be blocked</Typography.Text>
                {accounts.map((o) => <div key={o.id}>{o.name} ({o.provider_name}){o.blocked && ", blocked already"}</div>)}
            </div>
        )}
        {invitations.length > 0 && (
            <div>
                <Typography.Text strong>Invitations to be deleted</Typography.Text>
                {invitations.map((o) => <div key={o.id}>#{o.id} ({o.blueprint_name}), until <TimeText value={o.expires_at}/></div>)}
            </div>
        )}
    </Flex>
);
