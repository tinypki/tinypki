import {Button, Flex, Select, Typography} from "antd";
import {useState} from "react";

import {useTexts} from "./language";
import {detectPlatform, type Platform, PLATFORM_NAMES, PLATFORMS} from "./platform";

// websites can't link to it, so it has to be copied
const ADDRESS = "chrome://certificate-manager";

const Step = ({text}: { text: string }) => {
    const [before, after] = text.split(ADDRESS);
    return after === undefined ? text : <>{before}<Typography.Text code copyable>{ADDRESS}</Typography.Text>{after}</>;
};

/** How to install the certificate that has just been downloaded, on the system that the user seems to have, or another one. */
export function InstallGuide() {
    const [platform, setPlatform] = useState<Platform>(() => detectPlatform(navigator));
    const {t} = useTexts();

    return (
        <Flex vertical gap={12}>
            <Typography.Title level={4} style={{margin: 0}}>{t.installTitle}</Typography.Title>
            <Flex vertical gap={4}>
                <label htmlFor="platform">{t.installOn}</label>
                <Select<Platform> id="platform" value={platform} onChange={setPlatform} listHeight={320}
                                  options={PLATFORMS.map((value) => ({value, label: PLATFORM_NAMES[value]}))}/>
            </Flex>
            <ol style={{margin: 0, paddingInlineStart: 24, display: "grid", gap: 8}}>
                {t.install[platform].map((step) => <li key={step}><Step text={step}/></li>)}
            </ol>
            <Typography.Text type="secondary">{t.afterInstall}</Typography.Text>
            {/* a new tab: the file can't be downloaded again once this page is closed */}
            <Button href="/" target="_blank" block>{t.checkCertificate}</Button>
        </Flex>
    );
}
