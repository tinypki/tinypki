import {Flex, Layout} from "antd";
import type {ReactNode} from "react";

import {Brand} from "../src/components/Brand";
import {ThemeSwitch} from "../src/components/ThemeSwitch";
import {LanguageSwitch, useTexts} from "./language";

export function PageFrame({title, width, children}: { title: string; width: number; children: ReactNode }) {
    const {t} = useTexts();

    return (
        <Layout style={{minHeight: "100%"}}>
            <title>{`${title} · TinyPKI`}</title>
            <Flex vertical gap={24} style={{width: `min(${width}px, 100% - 32px)`, margin: "0 auto", padding: "40px 0"}}>
                <Flex justify="space-between" align="center" gap={12} wrap>
                    <Brand/>
                    <Flex align="center" gap={12}><LanguageSwitch/><ThemeSwitch labels={t.theme}/></Flex>
                </Flex>
                {children}
            </Flex>
        </Layout>
    );
}
