package server

import (
	"context"

	"github.com/joeg-ita/chark/internal/authn"
	"github.com/joeg-ita/chark/internal/authz"
	"github.com/joeg-ita/chark/internal/store"
	"github.com/joeg-ita/chark/pkg/api"
)

func groupName(g store.Group) string { return string(g.Source) + ":" + g.Name }

func (s *Server) listGroupRoles(q *request) (any, error) {
	gs, err := s.Store.ListGroupRoles(q.Context())
	return api.GroupRoleList{Items: convert(gs, func(g store.GroupRole) api.GroupRole {
		return api.GroupRole{Group: groupName(g.Group), Role: string(g.Role), Users: g.Users}
	})}, err
}

func (s *Server) listGroupMembers(q *request) (any, error) {
	gs, err := s.Store.ListGroupMembers(q.Context(), q.project.ID)
	return api.GroupMemberList{Items: convert(gs, func(g store.GroupMember) api.GroupMember {
		return api.GroupMember{Group: groupName(g.Group), Role: string(g.Role), Users: g.Users}
	})}, err
}

// changeGroup changes what the group in the path can do.
func (s *Server) changeGroup(q *request, action, role string, fn func(ctx context.Context, tx store.Store, g store.Group) error) (store.Group, error) {
	g, err := authn.ParseGroup(q.PathValue("group"))
	if err != nil {
		return g, err
	}
	return g, s.change(q, func(ctx context.Context, tx store.Store) (store.AuditEvent, error) {
		ev := s.event(q, action, "group", groupName(g))
		ev.Details = map[string]string{"name": groupName(g), "role": role}
		return ev, fn(ctx, tx, g)
	})
}

func (s *Server) setGroupRole(q *request) (any, error) {
	var in api.SetGlobalRoleRequest
	if err := q.decode(&in); err != nil {
		return nil, err
	}
	role := authz.GlobalRole(in.Role)
	if !role.Valid() {
		return nil, invalid("unknown global role %q", role)
	}
	out := api.GroupRole{Role: in.Role}
	g, err := s.changeGroup(q, "group.role", in.Role, func(ctx context.Context, tx store.Store, g store.Group) error {
		if err := tx.SetGroupRole(ctx, g, role); err != nil {
			return err
		}
		all, err := tx.ListGroupRoles(ctx)
		for _, o := range all {
			if o.Group == g {
				out.Users = o.Users
			}
		}
		return err
	})
	out.Group = groupName(g)
	return out, err
}

func (s *Server) removeGroupRole(q *request) (any, error) {
	_, err := s.changeGroup(q, "group.role", "", func(ctx context.Context, tx store.Store, g store.Group) error { return tx.RemoveGroupRole(ctx, g) })
	return nil, err
}

func (s *Server) setGroupMember(q *request) (any, error) {
	var in api.SetMemberRequest
	if err := q.decode(&in); err != nil {
		return nil, err
	}
	role := authz.ProjectRole(in.Role)
	if !role.Valid() {
		return nil, invalid("unknown project role %q", role)
	}
	out := api.GroupMember{Role: in.Role}
	g, err := s.changeGroup(q, "member.set", in.Role, func(ctx context.Context, tx store.Store, g store.Group) error {
		if err := tx.SetGroupMember(ctx, q.project.ID, g, role); err != nil {
			return err
		}
		all, err := tx.ListGroupMembers(ctx, q.project.ID)
		for _, o := range all {
			if o.Group == g {
				out.Users = o.Users
			}
		}
		return err
	})
	out.Group = groupName(g)
	return out, err
}

func (s *Server) removeGroupMember(q *request) (any, error) {
	_, err := s.changeGroup(q, "member.remove", "", func(ctx context.Context, tx store.Store, g store.Group) error {
		return tx.RemoveGroupMember(ctx, q.project.ID, g)
	})
	return nil, err
}
