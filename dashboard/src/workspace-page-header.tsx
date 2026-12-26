import type { ReactNode } from "react";

import { TabBar } from "./approval-center-primitives";

type WorkspacePageHeaderBase = {
  /** Omit when the title already names the page. */
  eyebrow?: string;
  title: string;
  description?: string;
  actions?: ReactNode;
  /**
   * Links between sibling pages, shown at the left of the toolbar at their natural size. Use this,
   * not `tabs`, when each entry is a page of its own: tabs switch content in place.
   */
  navigation?: ReactNode;
};

type WorkspacePageHeaderTabConfig<T extends string> = {
  tabs: Array<{ value: T; label: string; id?: string }>;
  activeTab: T;
  onTabChange: (value: T) => void;
};

export type WorkspacePageHeaderProps<T extends string> =
  | (WorkspacePageHeaderBase & WorkspacePageHeaderTabConfig<T>)
  | (WorkspacePageHeaderBase & {
      tabs?: undefined;
      activeTab?: undefined;
      onTabChange?: undefined;
    });

function WorkspacePageHeaderToolbar<T extends string>(props: {
  tabConfig: WorkspacePageHeaderTabConfig<T> | null;
  actions?: ReactNode;
  navigation?: ReactNode;
}) {
  if (!props.tabConfig && !props.actions && !props.navigation) {
    return null;
  }

  return (
    <div className={props.navigation ? "guard-page-header__toolbar guard-page-header__toolbar--nav" : "guard-page-header__toolbar"}>
      {props.navigation ? <div className="guard-page-header__nav">{props.navigation}</div> : null}
      {props.tabConfig ? (
        <div className="guard-page-header__tabs">
          <TabBar
            tabs={props.tabConfig.tabs}
            active={props.tabConfig.activeTab}
            onChange={props.tabConfig.onTabChange}
          />
        </div>
      ) : null}
      {props.actions ? (
        <div className="guard-page-header__actions">{props.actions}</div>
      ) : null}
    </div>
  );
}

export function WorkspacePageHeader<T extends string>(props: WorkspacePageHeaderProps<T>) {
  const { eyebrow, title, description, actions, navigation } = props;
  const tabConfig =
    props.tabs !== undefined
      ? {
          tabs: props.tabs,
          activeTab: props.activeTab,
          onTabChange: props.onTabChange,
        }
      : null;

  return (
    <div className="guard-page-header">
      <div className="guard-page-header__layout">
        <div className="guard-page-header__copy space-y-1">
          {eyebrow ? (
            <p className="text-xs font-semibold uppercase tracking-[0.18em] text-slate-400">{eyebrow}</p>
          ) : null}
          <h1 className="text-2xl font-semibold tracking-tight text-brand-dark">{title}</h1>
          {description ? <p className="text-sm text-slate-500">{description}</p> : null}
        </div>
        <WorkspacePageHeaderToolbar tabConfig={tabConfig} actions={actions} navigation={navigation} />
      </div>
    </div>
  );
}
