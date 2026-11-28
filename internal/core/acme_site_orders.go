package core

import "errors"

// Website dialogs can recover server-side progress after a reload without
// creating an order or depending on a browser's last request record.
func (s *Store) SiteACMEOrders(siteID string) ([]ACMEOrder, error) {
	if !ValidID(siteID) {
		return nil, errors.New("网站标识无效")
	}
	if _, err := s.Site(siteID); err != nil {
		return nil, errors.New("网站不存在")
	}
	rows, err := s.DB.Query(`SELECT id FROM acme_orders WHERE site_id=? ORDER BY created_at DESC,rowid DESC LIMIT 10`, siteID)
	if err != nil {
		return nil, err
	}
	ids := []string{}
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	out := []ACMEOrder{}
	for _, id := range ids {
		order, err := s.ACMEOrder(id)
		if err != nil {
			return nil, err
		}
		out = append(out, order)
	}
	return out, nil
}
